"""Lifecycle singleton entrypoint (relaybrain-pg-lifecycle). Packaged, not qualified.

Exactly one process per deployment holds one persistent session lease through
CapabilityLifecycleConsumer on one dedicated restricted connection (probe.py
151-153). It delivers the mounted signed snapshot at startup and then on the
configured cadence, waking at min(renewal_seconds, exp - skew - margin - now)
and never delivering an unchanged snapshot inside the skew+margin window
before its own exp: a timing edge never turns into a durable denial. Delivery
never extends authority: only a newly signed snapshot with a later expiry does.

When the last accepted authority reaches its margin without a newer snapshot
(the writer is late; K1 DEV finding F-LC-1: a whole-host stall delayed it for
more than the snapshot's lifetime), the singleton LAPSES instead of stopping:
it keeps its consumer, the database lease and the connection, delivers
nothing, writes one line, and reads the file again every LAPSE_POLL_SECONDS.
Nothing is written to the store: the deployment's own authority_expires_at
passes, so every reader refuses it as expired (the source's readiness answers
503 "expired") and nothing is served as fresh. The first changed snapshot ends
the lapse: one the pure verifier accepts and that is still outside its own
margin is delivered, the consumer applies it and the deployment is fresh again
("resumed", without a restart); one the verifier refuses is delivered too, so
the consumer records the durable denial and the loop stops (exit 3, a verdict);
a validly signed one that is already past its own margin (or that the verifier
refuses only because it expired) is not delivered, because the consumer could
only refuse it as expired, and the lapse goes on. At startup and at the margin
the same rule holds: a snapshot already past its own margin is never delivered.

A DEFERRED apply is neither a stop nor a denial: when the consumer answers {"deferred": <SQLSTATE>} (a transient
database refusal, 55P03 lock_not_available, 57014, 40001 or 40P01, that outlasted its own bounded retries, e.g. a
lock on rb_authority.compartment_grants held past lock_timeout), nothing was applied and nothing was denied. The
singleton keeps its consumer, lease and connection, writes one line, and after DEFERRED_BACKOFF_SECONDS (growing,
never more than DEFERRED_BACKOFF_SECONDS[-1] or renewal_seconds) reads the file again and delivers what it holds;
a snapshot that is by then past its own margin is not delivered and the authority lapses as above. Meanwhile the
deployment keeps the authority it last applied, which expires on its own (readers then refuse it as expired). On DEV
a burst of five 55P03 used to end in the durable denial and exit 3, which the unit never restarts.

The loop stops, releasing the lease, when the consumer records a durable
denial, when it accepts bytes the verifier refuses, on a connection/consumer
failure, or on SIGTERM/SIGINT; an expiry is never a stop. API replicas never
construct this consumer.

A stop whose cause is a lost or refused connection to the server (the server
restarted or is not up yet: a SQLSTATE of class 08, 57P01-57P03, or a libpq
OperationalError without one, anywhere in the error's cause chain;
readiness.reason_of) exits EXIT_CONNECTION_LOST (4), which the service manager
restarts, as the API's evidence-loss exit; every other stop stays a verdict
(exit 3). This is the reclassification D1 §3.6 (N12) leaves to slice D1-b: under
compose, and under the host units, a restart of the server no longer leaves the
singleton stopped until an operator acts, and the restarted process takes the
lease again. The login's CONNECTION LIMIT refusing a second session at connect
is such a refused connection too (libpq reports it without a SQLSTATE): a second
process is retried with the manager's backoff; the limit and the advisory lease
still keep one consumer, and a session that connects but meets the lease stops
with exit 3.

Not reclassified, and stated: a connect-time misconfiguration (a wrong password,
a missing role or database, a NOLOGIN login) also reaches here as a libpq
OperationalError without a SQLSTATE, so it too exits 4, and the host unit
(Restart=on-failure, RestartSec=5s) or compose restarts it every few seconds,
one stderr line each time, until the configuration is fixed.
"""
import hashlib
import http.server
import json
import logging
import signal
import ssl
import threading
import time
import urllib.error
import urllib.request
import jwt
from .foundation.postgres.deployment_config import load_lifecycle_config, read_snapshot_file, ConfigRefused
from .foundation.postgres.lifecycle_capabilities import CapabilityLifecycleConsumer
from .foundation.postgres.protocols import AuthorityUnavailable
from .foundation.postgres.readiness import reason_of
from .lifecycle import verify_snapshot

_LOG=logging.getLogger("relaybrain.pg_lifecycle")
_PROCESS_LEASE=threading.Lock()
# While lapsed the snapshot file is read again this often (never less often than renewal_seconds), so a fresher
# snapshot is applied about this long after it reaches the file.
LAPSE_POLL_SECONDS=1.0
# While lapsed one more line every this many seconds, so a long outage stays visible in the journal.
LAPSE_REMINDER_SECONDS=300
# After a deferred apply (a transient database refusal outlasted the consumer's own retries) the next delivery waits
# this long: the n-th deferral in a row waits the n-th entry, the last one from then on, never more than renewal_seconds.
DEFERRED_BACKOFF_SECONDS=(1.0,2.0,4.0,8.0,15.0)
EXIT_CONNECTION_LOST=4  # the server connection was lost or refused: restarted by the service manager (D1 §3.6, N12)
CAUSE_DEPTH=8           # how far connection_lost follows an error's cause chain

class SingletonStopped(RuntimeError):
    """The loop ended; the reason names why (denied, unverified, stopped, unavailable). connection_lost is True only
    when the cause was a lost or refused server connection."""
    def __init__(self,message,connection_lost=False):
        super().__init__(message);self.connection_lost=connection_lost is True

def connection_lost(error):
    """True when the error, or an error in its cause chain (__cause__, else __context__), is a lost or refused server
    connection by readiness.reason_of: SQLSTATE class 08, 57P01-57P03, or an OperationalError without a SQLSTATE."""
    seen=0
    while error is not None and seen<CAUSE_DEPTH:
        if reason_of(error)=="connection":return True
        error=error.__cause__ if error.__cause__ is not None else error.__context__;seen+=1
    return False

def _psycopg_connect(conninfo):
    import psycopg
    return psycopg.connect(conninfo,autocommit=False)

def _digest(raw):
    return hashlib.sha256(raw.strip()).hexdigest()

read_snapshot=read_snapshot_file  # owner-only, no symlink, bounded; b"" on refusal
STANDBY_POLL_SECONDS=2.0
MAX_HTTP_SNAPSHOT_BYTES=1048576

class HttpSnapshotSource:
    """[C11] Authenticated internal pull client for signed snapshot.jwt (Core port 3002)."""
    def __init__(self,url,credential=None,*,timeout=10.0,ca_file=None,opener=None):
        self.url=str(url);self.credential=credential;self.timeout=float(timeout)
        self.ca_file=ca_file;self._opener=opener
        self._ssl_ctx=None
        if self.url.startswith("https://"):
            self._ssl_ctx=ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
            self._ssl_ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    def __call__(self,_ignored=None):
        headers={"Accept":"application/jwt, application/octet-stream, text/plain"}
        if self.credential:headers["Authorization"]="Bearer "+self.credential
        req=urllib.request.Request(self.url,headers=headers,method="GET")
        try:
            if self._opener is not None:
                resp=self._opener(req,timeout=self.timeout,context=self._ssl_ctx)
            else:
                resp=urllib.request.urlopen(req,timeout=self.timeout,context=self._ssl_ctx)
            with resp as handle:
                if getattr(handle,"status",200)!=200:return b""
                data=handle.read(MAX_HTTP_SNAPSHOT_BYTES+1)
            return data if len(data)<=MAX_HTTP_SNAPSHOT_BYTES else b""
        except Exception:
            return b""

def _start_status_server(singleton,host,port):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path=="/livez":
                code=200;payload={"live":True,"role":singleton.role}
            elif self.path in ("/readyz","/healthz"):
                ready=singleton.role in ("leader","standby") and not singleton.stop_event.is_set()
                code=200 if ready else 503
                payload={"ready":ready,"role":singleton.role}
            else:
                code=404;payload={"error":"not_found"}
            body=json.dumps(payload,separators=(",",":")).encode("utf-8")
            self.send_response(code);self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
        def log_message(self,*args):pass
    server=http.server.ThreadingHTTPServer((host,int(port)),Handler)
    t=threading.Thread(target=server.serve_forever,name="rb-lifecycle-status",daemon=True);t.start()
    return server,t

class Singleton:
    def __init__(self,config,*,connect=None,consumer_factory=CapabilityLifecycleConsumer,clock=time.time,
                 read=None,stop_event=None,standby=None,standby_poll_seconds=None,process_lease=True,codemap_syncer=None):
        self.config=config;self.connect=connect or _psycopg_connect;self.consumer_factory=consumer_factory
        self.clock=clock
        if read is not None:
            self.read=read
        elif getattr(config,"snapshot_url",None):
            self.read=HttpSnapshotSource(config.snapshot_url,getattr(config,"snapshot_auth",None),
                timeout=getattr(config,"snapshot_poll_timeout",10.0),ca_file=getattr(config,"snapshot_ca_file",None))
        else:
            self.read=read_snapshot
        self.stop_event=stop_event or threading.Event()
        self.standby=bool(getattr(config,"standby",False) if standby is None else standby)
        self.standby_poll_seconds=float(getattr(config,"standby_poll_seconds",STANDBY_POLL_SECONDS) if standby_poll_seconds is None else standby_poll_seconds)
        self._enforce_process_lease=bool(process_lease)
        self.role="starting";self.standby_polls=0;self.promotions=0
        self.deliveries=0;self.reason=None;self.authority_until=None;self.last_digest=None
        self.lapsed_since=None;self.lapses=0;self.resumes=0;self._seen=None;self._reminded=None
        self.retry_at=None;self.deferrals=0;self.deferred=0
        if codemap_syncer is not None:
            self._codemap_syncer=codemap_syncer
        elif getattr(config,"codemap",None) is not None and config.codemap.get("enabled") is True:
            from .foundation.postgres.codemap_sync import CodemapLifecycleSyncer
            self._codemap_syncer=CodemapLifecycleSyncer.from_config(config.deployment.id,config.codemap)
        else:
            self._codemap_syncer=None
    def _verify(self,raw):
        """(payload, None) when the pure verifier accepts raw; (None, error) when it refuses."""
        c=self.config
        try:payload,_=verify_snapshot(raw,c.public_keys,c.deployment.issuer,c.deployment.audience,c.config_version)
        except Exception as error:return None,error
        return payload,None
    def _deliver(self,intake,raw):
        """One delivery of raw. The pure verifier runs once, before the consumer, only
        to learn exp; the consumer remains the sole authority on acceptance."""
        payload,_=self._verify(raw)
        result=intake.receive(raw);self.deliveries+=1
        if result.get("denied") is True:return "denied"
        state=result.get("deferred")
        if type(state) is str:
            self._defer(state)
            return None
        if payload is None:return "unverified"  # consumer accepted what the verifier refused: stop, never guess exp
        digest=_digest(raw)
        self.authority_until=payload["exp"];self.last_digest=digest;self.retry_at=None;self.deferrals=0
        if self._codemap_syncer is not None:
            self._codemap_syncer.sync_after_apply(intake,payload,digest,result.get("generation"))
        return None
    def _backoff(self):
        n=min(self.deferrals,len(DEFERRED_BACKOFF_SECONDS))
        return min(DEFERRED_BACKOFF_SECONDS[n-1],self.config.renewal_seconds)
    def _defer(self,state):
        """The consumer applied nothing and denied nothing (a transient database refusal outlasted its retries): keep
        the lease and the authority already applied, and deliver again after the backoff."""
        self.deferrals+=1;self.deferred+=1;delay=self._backoff();self.retry_at=self.clock()+delay
        _LOG.warning("relaybrain-pg-lifecycle: apply deferred by transient SQLSTATE %s (%d in a row); not a denial: "
                     "the deployment keeps its last applied authority until it expires; delivering again in %.1f s",
                     state,self.deferrals,delay)
    def _deferred_step(self,intake):
        """One delivery after a deferral: wait out the backoff, then deliver the snapshot on file unless it is already
        past its own margin (then the authority lapses until a fresher one arrives)."""
        if self.stop_event.wait(max(0,self.retry_at-self.clock())):self.reason="stopped";return
        self.retry_at=None;raw=self.read(self._snap_target())
        if self._past_margin(raw):
            self._lapse(raw,"the snapshot was deferred by a transient database refusal until past its margin");return
        self.reason=self._deliver(intake,raw)
    def _margin_of(self,exp):
        a=self.config.admission
        return exp-a.skew_bound_seconds-a.safety_margin_seconds
    def _margin_at(self):
        return self._margin_of(self.authority_until)
    def _past_margin(self,raw):
        """True for a snapshot whose only fault is time: the verifier accepts it and its own margin has passed, or
        the verifier refuses it ONLY as expired (PyJWT checks the signature first, so an expired one is validly
        signed by a configured key). Delivering it could only end in the consumer's refusal as expired, a durable
        denial on a timing edge. Every other refusal is not past the margin: it is delivered and denied."""
        payload,error=self._verify(raw)
        if payload is not None:return self.clock()>=self._margin_of(payload["exp"])
        return isinstance(error,jwt.ExpiredSignatureError)
    def _poll_seconds(self):
        return min(LAPSE_POLL_SECONDS,self.config.renewal_seconds)
    def _lapse(self,raw,why):
        self.lapsed_since=self._reminded=self.clock();self.lapses+=1;self._seen=_digest(raw)
        _LOG.warning("relaybrain-pg-lifecycle: authority lapsed (expired): %s; the deployment is not fresh and nothing "
                     "is served as fresh; holding the lease and reading the snapshot file every %.1f s for a fresher "
                     "signed snapshot",why,self._poll_seconds())
    def _lapsed_step(self,intake):
        """One poll while lapsed: deliver the first changed snapshot that is not past its own margin."""
        if self.stop_event.wait(self._poll_seconds()):self.reason="stopped";return
        now=self.clock()
        if now-self._reminded>=LAPSE_REMINDER_SECONDS:
            self._reminded=now
            _LOG.warning("relaybrain-pg-lifecycle: still lapsed (expired) after %d s; no fresher signed snapshot has "
                         "reached the file",int(now-self.lapsed_since))
        raw=self.read(self._snap_target());digest=_digest(raw)
        if digest==self._seen or digest==self.last_digest:return
        if self.retry_at is not None and now<self.retry_at:return  # a deferred delivery waits out its backoff
        self._seen=digest
        if self._past_margin(raw):
            _LOG.warning("relaybrain-pg-lifecycle: a changed snapshot is already past its own margin; not delivered; "
                         "still lapsed")
            return
        self.reason=self._deliver(intake,raw)
        if self.reason is None and self.retry_at is not None:
            self._seen=None  # deferred: still lapsed; the same snapshot is delivered again after the backoff
            return
        if self.reason is None:
            _LOG.warning("relaybrain-pg-lifecycle: resumed: a fresher signed snapshot was applied after %.1f s lapsed",
                         now-self.lapsed_since)
            self.lapsed_since=self._seen=None;self.resumes+=1
    def _snap_target(self):
        return getattr(self.config,"snapshot_file",None)

    def _run_leader(self,intake):
        c=self.config
        self.role="leader"
        raw=self.read(self._snap_target())
        if self._past_margin(raw):self._lapse(raw,"the snapshot on disk at startup is already past its margin")
        else:self.reason=self._deliver(intake,raw)
        while self.reason is None:
            if self.lapsed_since is not None:
                self._lapsed_step(intake);continue
            if self.retry_at is not None:
                self._deferred_step(intake);continue
            wake=min(c.renewal_seconds,max(0,self._margin_at()-self.clock()))
            if self.stop_event.wait(wake):self.reason="stopped";break
            now=self.clock();raw=self.read(self._snap_target())
            if now>=self._margin_at() and (_digest(raw)==self.last_digest or self._past_margin(raw)):
                # Inside the margin an unchanged snapshot is never delivered (the consumer would refuse
                # it at exp on its own clock), nor one already past its own margin: the authority lapses
                # until a fresher one arrives (F-LC-1), it never stops the loop.
                self._lapse(raw,"no newer snapshot reached the file by the margin of the last one");continue
            self.reason=self._deliver(intake,raw)

    def run(self):
        """Blocks until stopped. Refuses a second in-process run; in standby mode polls single-arg pg_try_advisory_lock(self._key)."""
        if self._enforce_process_lease and not _PROCESS_LEASE.acquire(False):raise SingletonStopped("consumer already active in this process")
        c=self.config;connection=None;status_srv=None;status_thread=None
        try:
            if getattr(c,"status_port",None) is not None:
                status_srv,status_thread=_start_status_server(self,getattr(c,"status_host",None) or "0.0.0.0",c.status_port)
            connection=self.connect(c.conninfo)
            while self.reason is None:
                consumer=self.consumer_factory(connection,c.deployment.id,c.public_keys,c.deployment.issuer,c.deployment.audience,
                    c.config_version,c.admission)
                try:
                    with consumer as intake:
                        if self.standby and self.standby_polls>0:
                            self.promotions+=1
                        self._run_leader(intake)
                        break
                except AuthorityUnavailable as error:
                    if not self.standby or "already active" not in str(error):
                        raise
                    if self.role!="standby":
                        self.role="standby"
                        _LOG.info("relaybrain-pg-lifecycle: another pod holds lease key; entering warm standby (poll %.1f s)",
                                  self.standby_poll_seconds)
                    self.standby_polls+=1
                    if self.stop_event.wait(self.standby_poll_seconds):
                        self.reason="stopped";break
        except SingletonStopped:raise
        except Exception as error:
            self.reason="unavailable"
            raise SingletonStopped("unavailable: "+type(error).__name__,connection_lost(error)) from error
        finally:
            self.role="stopped"
            if status_srv is not None:
                try:status_srv.shutdown();status_srv.server_close()
                except Exception:pass
                if status_thread is not None:status_thread.join(1.0)
            if connection is not None:
                try:connection.close()
                except Exception:pass
            if self._enforce_process_lease:
                _PROCESS_LEASE.release()
        return self.reason

def main(argv=None):
    import argparse,sys
    parser=argparse.ArgumentParser(description="RelayBrain lifecycle singleton (private, unqualified)")
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    # Exit codes (docs/pg-deployment.md): 0 after a signal stop; 4 when the
    # server connection was lost or refused (restarted; a connect-time
    # misconfiguration such as a wrong password, a missing role or database or
    # NOLOGIN lands here too and restarts every RestartSec); 3 for a durable denial,
    # an unverifiable accepted snapshot, a refused lease, any other consumer
    # failure or a refused configuration. One stderr line, never a traceback. An
    # expiry is never an exit: the singleton lapses and resumes on the next
    # fresher snapshot (K1 DEV finding F-LC-1). A transient database refusal
    # (lock or statement timeout, serialization or deadlock abort) is never an
    # exit either: the apply is deferred and delivered again after a backoff.
    try:config=load_lifecycle_config(args.config)
    except ConfigRefused as error:
        sys.stderr.write("relaybrain-pg-lifecycle refused configuration: "+str(error)+chr(10));sys.exit(3)
    stop=threading.Event()
    for name in (signal.SIGTERM,signal.SIGINT):signal.signal(name,lambda *_:stop.set())
    try:reason=Singleton(config,stop_event=stop).run()
    except SingletonStopped as error:
        if error.connection_lost:
            sys.stderr.write("relaybrain-pg-lifecycle stopped: "+str(error)+"; the server connection was lost or refused;"
                             " exiting with code %d so that the service manager restarts it%s"%(EXIT_CONNECTION_LOST,chr(10)))
            sys.exit(EXIT_CONNECTION_LOST)
        sys.stderr.write("relaybrain-pg-lifecycle stopped: "+str(error)+chr(10));sys.exit(3)
    if reason!="stopped":sys.stderr.write("relaybrain-pg-lifecycle stopped: "+reason+chr(10))
    sys.exit(0 if reason=="stopped" else 3)

if __name__=="__main__":main()
