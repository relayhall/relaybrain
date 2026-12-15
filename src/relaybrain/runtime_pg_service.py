"""PostgreSQL native API entrypoint (relaybrain-pg-source). Packaged, not qualified.

Startup order (docs/pg-deployment.md):
 1. load the private JSON config and mounted secret files (refuse on any defect);
 2. construct HostCollector and take one warm-up sample (probe.py 159-160); a
    ClockUnavailable there (a sample past its 250 ms TTL deadline under load)
    is a transient "not yet": sampled again until ready_wait has passed;
 3. open the reviewed Pools under the shared startup deadline (probe.py 209);
 4. prove both restricted logins by session_user (probe.py 213-214);
 5. open the dedicated association connection through an AssociationLink, which
    records its identity pins (login, application_name, server address and
    incarnation, TLS, session settings), and pin the primary incarnation
    (probe.py 161; a configured postmaster_start must match exactly);
 6. build DisciplineMonitor and start the split-producer supervisor, then wait
    up to ready_wait for real observations (probe.py 162-207);
 7. build_native(capability_mode=True) (probe.py 210);
 8. run the readiness conjunction: initialized, undenied, unexpired lifecycle
    checkpoint and clock evidence; a verdict (denied, not initialized,
    expired, ...) refuses at once, a transient "not yet" (the deployment row
    held by a lifecycle apply, K1 DEV finding F-DEV46-1) is re-checked until
    ready_wait has passed; refuse to serve otherwise;
 9. serve ASGI with the same uvicorn call legacy runtime.py uses.
A start refused on a VERDICT (configuration, identity, incarnation, a denied,
uninitialized or expired lifecycle checkpoint, any other error) exits 3, which
the service manager does not restart. A start that only met transients until
ready_wait ran out (the warm-up sample, the wait for clock evidence, a held
deployment row or a lost read connection in readiness) raises StartupNotReady
and exits EXIT_NOT_READY (5), which it restarts (K1 review of 461edf7a, B1).
Shutdown order: the server stops admission and drains, then the supervisor
stops (invalidating evidence), then Constructed.close waits for source workers
and closes pools, then the association connection closes (probe.py 326-332).
If a producer thread is still alive after the bounded join, nothing that the
producer may still touch is closed: close() reports False, main exits 2 and
process termination is the final supervisor action (probe.py 328-330).
There is no ready flag, no SQLite fallback and no schema application.

While serving, the link keeps the association connection only while it is
proven usable and otherwise drops and re-opens it under the pinned identity
(K1 production finding F-PROD-5); its conninfo adds TCP keepalives and
tcp_user_timeout (deployment_config.ASSOCIATION_TCP). When the supervisor ends as fatal
(no association completed within its evidence deadline, or a re-opened session
failed its identity pins) one stderr line names it, the server is told to stop,
and main exits 4 so that the service manager restarts the process; if shutdown
does not finish within FATAL_EXIT_GRACE seconds the process exits 4 at once.
"""
import asyncio
import dataclasses
import json
import os
import sys
import threading
import time
from pathlib import Path
from .foundation.postgres.association import AssociationLink, read_pins
import hashlib
from .foundation.cas_backend import CasError, S3CasBackend
from .foundation.postgres.clock_collector import ClockUnavailable, HostCollector, primary_sql_receipt
from .foundation.postgres.clock_monitor import DisciplineMonitor
from .foundation.postgres.clock_remote import K8sRemotePgClockProvider
from .foundation.postgres.clockd_client import ClockdEvidence
from .foundation.postgres.deployment_config import load_api_config, ConfigRefused
from .foundation.postgres.supervision import ClockSupervisor, PrimaryAssociation
from .runtime_pg import Pools, build_native

class StartupRefused(RuntimeError):
    """A prerequisite failed; all partially created resources were released."""

class StartupNotReady(StartupRefused):
    """A prerequisite answered only a transient "not yet" for the whole ready_wait; released like a refusal, but main
    exits EXIT_NOT_READY (restarted by the service manager) instead of 3 (kept for verdicts)."""

BOOT_ID_FILE="/proc/sys/kernel/random/boot_id"
APPLICATION_NAME="relaybrain-pg-source"  # deployment_config.ApiConfig.native_conninfo sets it
EXIT_EVIDENCE_LOST=4
EXIT_NOT_READY=5  # startup met only transients until ready_wait ran out; Restart=on-failure restarts it (not 3)
FATAL_EXIT_GRACE=15.0
READY_RECHECK_PAUSE=.05  # seconds between two startup readiness checks (or warm-up samples) while the answer is "not yet"
# D1 amendment A2 (E611, A2-1 A): how long a start that found an expired checkpoint waits for a fresh one before it parks
# (exit 3): 3 x the checkpoint lifetime, at least 60 s, at most 5 min. The lifetime is the lifecycle contract's
# (readiness.CHECKPOINT_LIFETIME, verify_snapshot's exp - iat <= 60 s), so the window is 180 s.
STARTUP_WINDOW_FACTOR=3
# While the answer is awaiting-checkpoint the start re-checks about once a second (the lifecycle renews every 15 s), not
# every READY_RECHECK_PAUSE: about 180 transactions in the window instead of about 3,600.
AWAITING_RECHECK_PAUSE=1.0
STARTUP_WINDOW_MIN=60.0
STARTUP_WINDOW_MAX=300.0

def startup_window(lifetime_seconds):
    """The A2 start-up window for a checkpoint lifetime in seconds: 3 x it, clamped to [60 s, 5 min]."""
    return min(STARTUP_WINDOW_MAX,max(STARTUP_WINDOW_MIN,STARTUP_WINDOW_FACTOR*float(lifetime_seconds)))

def log_line(line):
    """One complete stderr line (the journal); callers pass type names and counts only, never a message or secret."""
    try:
        sys.stderr.write(line+chr(10));sys.stderr.flush()
    except Exception:
        pass

def _psycopg_connect(conninfo):
    import psycopg
    return psycopg.connect(conninfo,autocommit=False)

def _session_user(connection):
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT session_user");row=cursor.fetchone()
    finally:connection.rollback()
    return row[0] if row else None

class Service:
    """Owns every runtime resource; build() either returns a servable app or refuses."""
    def __init__(self,config,*,connect=None,pool_factory=None,collector_factory=HostCollector,associate=None,
                 receipt=primary_sql_receipt,boot_id_file=BOOT_ID_FILE,pins=read_pins,supervision=None,
                 link_options=None,log=log_line,hard_exit=os._exit,fatal_grace=FATAL_EXIT_GRACE,
                 clockd_factory=ClockdEvidence,checkpoint_window=None,awaiting_pause=None,
                 k8s_clock_factory=K8sRemotePgClockProvider,s3_backend_factory=S3CasBackend):
        from .foundation.postgres.readiness import CHECKPOINT_LIFETIME
        self.checkpoint_window=(startup_window(CHECKPOINT_LIFETIME.total_seconds()) if checkpoint_window is None
                                else float(checkpoint_window))
        self.awaiting_pause=AWAITING_RECHECK_PAUSE if awaiting_pause is None else float(awaiting_pause)
        self.config=config;self.connect=connect or _psycopg_connect;self.pool_factory=pool_factory
        self.collector_factory=collector_factory;self.associate=associate;self.receipt=receipt
        self.clockd_factory=clockd_factory
        self.k8s_clock_factory=k8s_clock_factory;self.s3_backend_factory=s3_backend_factory
        self.cas_backend=None
        self.boot_id_file=boot_id_file;self.pins=pins
        # Optional ClockSupervisor / AssociationLink keywords (evidence_deadline, backoff); defaults are the reviewed ones.
        self.supervision=dict(supervision or {});self.link_options=dict(link_options or {})
        self.log=log;self.hard_exit=hard_exit;self.fatal_grace=fatal_grace
        self.collector=None;self.pools=None;self.governor_pool=None;self.link=None;self.association_connection=None;self.monitor=None
        self.supervisor=None;self.built=None;self.app=None;self.closed=False;self.unresolved=False
        self.fatal=None;self.server=None;self.state_lock=threading.Lock()
    def build(self):
        c=self.config
        try:
            if getattr(c,"s3",None) is not None:
                self.cas_backend=self.s3_backend_factory(c.s3)
                try:self.cas_backend.verify_r_d()
                except CasError:raise StartupRefused("cas policy Rule R-d violated") from None
            boot_id=Path(self.boot_id_file).read_text().strip()
            profile=getattr(c,"clock_profile","clockd" if c.clockd_socket is not None else "host-unit")
            self._clock_profile=profile
            if profile=="k8s-remote":
                kr=dict(c.k8s_remote or {})
                k8s_container=kr.get("container") or hashlib.sha256(("k8s-pg:"+c.deployment.id+":"+c.database.dbname).encode()).hexdigest()
                k8s_net=hashlib.sha256(("k8s-net:"+c.deployment.id+":"+c.database.host).encode()).hexdigest()
                self.collector=self.k8s_clock_factory(
                    kr.get("host_identity","k8s-pod")+":"+boot_id,
                    container=k8s_container,
                    max_wall_step_ns=kr.get("max_wall_step_ns",1_000_000),
                    max_rtt_ns=kr.get("max_rtt_ns",25_000_000),
                    require_ssl=kr.get("require_ssl",True),
                    allow_failover_repin=kr.get("allow_failover_repin",True),
                    repin_jitter_max_s=kr.get("repin_jitter_max_s",0.5),
                )
            elif c.clockd_socket is None:
                self.collector=self.collector_factory(c.helper,c.helper_sha256,boot_id)
            else:
                # Solo-Compose (D1): the warm-up resolves the primary through clockd, once per process.
                self.collector=self.clockd_factory(c.clockd_socket,c.clockd_uid,boot_id,c.database.hostaddr)
            self._warm_up(c.ready_wait)  # warm-up sample; never synchronized alone
            self.pools=Pools(c.native_conninfo,c.channel_conninfo,c.resources,timeout=c.startup_timeout,factory=self.pool_factory)
            with self.pools.checkout() as connection:
                if _session_user(connection)!=c.native_user:raise StartupRefused("native login identity")
            with self.pools.pinned.try_checkout() as connection:
                if _session_user(connection)!=c.channel_user:raise StartupRefused("channel login identity")
            if getattr(c,"governor_conninfo",None) is not None:
                pool_cls=self.pool_factory
                if pool_cls is None:
                    from psycopg_pool import ConnectionPool
                    pool_cls=ConnectionPool
                self.governor_pool=pool_cls(c.governor_conninfo,min_size=1,max_size=2,max_waiting=2,timeout=2,open=False)
                self.governor_pool.open(wait=True,timeout=c.startup_timeout)
                with self.governor_pool.connection(timeout=2) as connection:
                    if _session_user(connection)!=c.governor_user:raise StartupRefused("governor login identity")
            link_kw=dict(self.link_options)
            if profile=="k8s-remote":link_kw["allow_failover"]=True
            self.link=AssociationLink(self.connect,c.association_conninfo,user=c.native_user,application_name=APPLICATION_NAME,
                pins=self.pins,log=self.log,**link_kw)
            try:self.association_connection=self.link.open()
            except Exception as error:raise StartupRefused("association identity ("+type(error).__name__+")") from None
            stamp=self.receipt(self.association_connection).postmaster
            if c.postmaster_start is not None and stamp!=c.postmaster_start:raise StartupRefused("primary incarnation changed")
            if self.link.pinned["postmaster"]!=stamp:raise StartupRefused("primary incarnation changed")
            if profile=="k8s-remote":
                self.collector.pinned_postmaster=stamp
                association=PrimaryAssociation(k8s_container,k8s_net,c.database.hostaddr,stamp)
                extra={"paired":self.collector.sample}
            elif c.clockd_socket is None:
                association=PrimaryAssociation(c.container_id,c.network_id,c.address,stamp)
                extra={} if self.associate is None else {"associate":self.associate}
            else:
                association=PrimaryAssociation(*self.collector.primary,stamp)
                extra={"paired":self.collector.sample}
            self.monitor=DisciplineMonitor(c.bounds,self.collector.identity,association.identity)
            if profile=="k8s-remote" and hasattr(self.collector,"attach_monitor"):
                self.collector.attach_monitor(self.monitor)
            self.supervisor=ClockSupervisor(self.monitor,self.collector,association,self.association_connection,
                link=self.link,on_fatal=self._fatal,log=self.log,**extra,**self.supervision).start()
            if not self.supervisor.wait_ready(c.ready_wait):
                # The supervisor ends as fatal before serving only on an identity verdict (a re-opened association
                # session whose pins changed); otherwise no evidence within ready_wait is a transient.
                if self.supervisor.fatal is not None:raise StartupRefused("clock evidence producer lost")
                raise StartupNotReady("clock evidence unavailable (for %s s)"%_seconds(c.ready_wait))
            build_extra={}
            if self.cas_backend is not None:build_extra["cas_backend"]=self.cas_backend
            if getattr(c,"drivers",None) is not None:build_extra["drivers_config"]=c.drivers
            if getattr(c,"kf",None) is not None:build_extra["kf_config"]=c.kf
            if getattr(c,"governor",None) is not None:build_extra["governor_config"]=c.governor
            if getattr(c,"clamav",None) is not None:build_extra["clamav_config"]=c.clamav
            if getattr(c,"embedder",None) is not None:build_extra["embedder_config"]=c.embedder
            if self.governor_pool is not None:build_extra["governor_pool"]=self.governor_pool
            if getattr(c,"query_rules",None) is not None:build_extra["query_rules"]=c.query_rules
            if getattr(c,"enable_mcp",False):build_extra["enable_mcp"]=True
            if getattr(c,"codemap",None) is not None:build_extra["codemap_config"]=c.codemap
            self.built=build_native(pools=self.pools,deployment=c.deployment,chain=c.chain,public_keys=c.public_keys,
                channel_secret=c.channel_secret,cas=c.cas,categories=list(c.categories),bounds=c.bounds,
                monitor=self.monitor,capability_mode=True,login=c.native_user,
                document_erasure=c.documents.erasure,**build_extra)
            self.pools=self.built.pools
            # Public readiness path: the same awaitable /healthz uses (Readiness.check).
            ready=self.built.source.ready
            if ready is None:raise StartupRefused("lifecycle/readiness prerequisite")
            asyncio.run(self._startup_readiness(ready,c.ready_wait))
            self.app=self.built.app
            return self.app
        except StartupRefused:
            self.close();raise
        except Exception as error:
            self.close();raise StartupRefused(type(error).__name__) from error
        except BaseException:
            # KeyboardInterrupt/SystemExit propagate unchanged after release.
            self.close();raise
    def _warm_up(self,wait):
        """The warm-up sample. A ClockUnavailable is a transient "not yet" (a sample that outran its 250 ms TTL
        deadline under load, or the time service between two states): sampled again every READY_RECHECK_PAUSE
        seconds until `wait` (ready_wait) has passed since the first sample, then StartupNotReady. Any other error
        propagates (build turns it into a refusal by type name, exit 3): a helper that cannot be opened is a
        configuration defect, not a "not yet"."""
        started=time.monotonic();samples=0
        while True:
            samples+=1
            try:
                if hasattr(self.collector,"collect"):
                    self.collector.collect()
                else:
                    self.collector.read_host_discipline()
            except ClockUnavailable:
                if time.monotonic()-started>=wait:
                    raise StartupNotReady("clock warm-up sample (ClockUnavailable for %s s)"%_seconds(wait)) from None
                if samples==1:
                    self.log("relaybrain-pg-source: startup clock sample not yet (ClockUnavailable); sampling again for up to %s s"
                             %_seconds(wait))
                time.sleep(READY_RECHECK_PAUSE)
                continue
            if samples>1:
                self.log("relaybrain-pg-source: startup clock sample passed after %d samples in %.2f s"
                         %(samples,time.monotonic()-started))
            return
    async def _startup_readiness(self,ready,wait):
        """Readiness before serving. A verdict refuses at once with its reason (exit 3, e.g. the expired checkpoint
        after a long outage, docs/pg-deployment.md N3); a transient answer is checked again every
        READY_RECHECK_PAUSE seconds until `wait` (ready_wait) has passed since the first check, and only then raises
        StartupNotReady (exit 5, restarted), naming the last transient reason. A lock timeout is therefore a "not
        yet", never a verdict: a lifecycle apply holding the deployment row (F-DEV46-1) delays the start, including
        the restart after exit 4, by its hold."""
        started=time.monotonic();checks=0;said=None;awaiting=None
        begin=getattr(ready,"begin_startup",None)
        if begin is not None:begin()
        while True:
            verdict=await ready.check();checks+=1
            if verdict.ready is True:
                end=getattr(ready,"end_startup",None)
                if end is not None:end()
                if awaiting is not None:
                    self.log("relaybrain-pg-source: a checkpoint issued after this start arrived after %.1f s; serving"
                             %(time.monotonic()-awaiting))
                if checks>1:
                    self.log("relaybrain-pg-source: startup readiness passed after %d checks in %.2f s"
                             %(checks,time.monotonic()-started))
                return
            if verdict.reason=="awaiting-checkpoint":
                # A2: the checkpoint found at start is expired (a reboot, a long outage). Not a verdict while the
                # window lasts: nothing is served, and only a checkpoint issued after this start is accepted.
                now=time.monotonic()
                if awaiting is None:
                    awaiting=now
                    self.log("relaybrain-pg-source: startup readiness awaiting-checkpoint: the lifecycle checkpoint is"
                             " expired; waiting up to %s s for one issued after this start"%_seconds(self.checkpoint_window))
                if now-awaiting>=self.checkpoint_window:self._park_expired()
                said=verdict.reason
                await asyncio.sleep(self.awaiting_pause)
                continue
            if not verdict.transient:raise StartupRefused("lifecycle/readiness prerequisite (%s)"%verdict.reason)
            if awaiting is not None:
                # A2: once the start is awaiting a checkpoint, the window counts from the FIRST awaiting-checkpoint
                # answer and a transient (however long, however often) neither resets it nor ends the start with
                # exit 5: no checkpoint in the window is a park (exit 3), as ruled.
                if time.monotonic()-awaiting>=self.checkpoint_window:self._park_expired()
                await asyncio.sleep(self.awaiting_pause)
                continue
            if time.monotonic()-started>=wait:
                raise StartupNotReady("lifecycle/readiness prerequisite (%s for %s s)"%(verdict.reason,_seconds(wait)))
            if verdict.reason!=said:
                said=verdict.reason
                self.log("relaybrain-pg-source: startup readiness not yet (%s); re-checking for up to %s s"
                         %(verdict.reason,_seconds(wait)))
            await asyncio.sleep(READY_RECHECK_PAUSE)
    def _park_expired(self):
        """A2: no checkpoint issued after this start within the window. The detail goes on its own line; the refusal
        itself is the N3 line operators and readback key on, ending in `(expired)` (exit 3, parked)."""
        self.log("relaybrain-pg-source: startup readiness: no checkpoint issued after this start within %s s"
                 %_seconds(self.checkpoint_window))
        raise StartupRefused("lifecycle/readiness prerequisite (expired)")
    def close(self):
        """Idempotent reverse-order release; safe after a partial build.

        Returns False when a producer thread outlived its bounded join: evidence
        is invalidated, but the pools and the association connection that thread
        may still use are deliberately left open (probe.py 328-330). The caller
        must exit non-zero; process termination reclaims them.
        """
        if self.closed:return not self.unresolved
        self.closed=True
        if self.supervisor is not None and self.supervisor.stop() is False:
            self.unresolved=True;return False
        if self.monitor is not None:self.monitor.invalidate()
        if self.built is not None:self.built.close()
        elif self.pools is not None:self.pools.close()
        if self.governor_pool is not None and not getattr(self.governor_pool,"closed",False):
            try:self.governor_pool.close()
            except Exception:pass
        if self.link is not None:self.link.close()
        elif self.association_connection is not None:
            try:self.association_connection.close()
            except Exception:pass
        return True
    def _fatal(self,reason):
        """Supervisor callback (a producer thread): stop serving and exit EXIT_EVIDENCE_LOST, bounded."""
        with self.state_lock:
            if self.fatal is not None:return
            self.fatal=reason;server=self.server
        self.log("relaybrain-pg-source: exiting with code %d so that the service manager restarts it"%EXIT_EVIDENCE_LOST)
        if server is not None:server.should_exit=True
        timer=threading.Timer(self.fatal_grace,self._hard_exit_now);timer.daemon=True;timer.start()
    def _hard_exit_now(self):
        self.log("relaybrain-pg-source: shutdown after the evidence loss took longer than %.0f s; exiting %d now"
                 %(self.fatal_grace,EXIT_EVIDENCE_LOST))
        self.hard_exit(EXIT_EVIDENCE_LOST)
    def attach(self,server):
        """The running server; a fatal end that came first stops it at once."""
        with self.state_lock:
            self.server=server;fatal=self.fatal
        if fatal is not None:server.should_exit=True

def _seconds(value):
    """ready_wait as written in the journal: 3 -> "3", 0.5 -> "0.5"."""
    return ("%.3f"%value).rstrip("0").rstrip(".")

def serve(app,host,port,service=None):
    # What uvicorn.run(app, **the same keywords) does for one worker without reload (uvicorn 0.52.4 main.run):
    # Config, load_app, Server.run, KeyboardInterrupt swallowed, exit 3 when the server never started. The Server
    # is kept so that a fatal evidence loss can end it from the supervisor thread (should_exit), without a signal.
    import uvicorn
    config=uvicorn.Config(app,host=host,port=port,log_level="warning",access_log=False)
    config.load_app()
    server=uvicorn.Server(config)
    if service is not None:service.attach(server)
    try:server.run()
    except KeyboardInterrupt:pass
    if not server.started and (service is None or service.fatal is None):sys.exit(3)

def apply_sibling_ingest_categories(config, api_config_path):
    """Ensure API categories include categories required by sibling ingest.json (e.g. relayhall_source)."""
    ingest_sibling = Path(api_config_path).with_name("ingest.json")
    if not (ingest_sibling.is_file() and not ingest_sibling.is_symlink()):
        return config
    try:
        ingest_doc = json.loads(ingest_sibling.read_text(encoding="utf-8"))
    except Exception:
        return config
    if not (isinstance(ingest_doc, dict) and isinstance(ingest_doc.get("relayhall_source"), dict)):
        return config
    from .foundation.postgres.notes import derive_api_categories
    derived = tuple(derive_api_categories(
        config.categories,
        ingest_cfg=ingest_doc,
        codemap_enabled=bool(getattr(config, "codemap", None) and config.codemap.get("enabled")),
    ))
    if derived != config.categories:
        return dataclasses.replace(config, categories=derived)
    return config


def main(argv=None):
    import argparse
    parser=argparse.ArgumentParser(description="RelayBrain PostgreSQL native API (private, unqualified)")
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    # Exit codes (docs/pg-deployment.md): 0 after a clean shutdown; 3 when the
    # configuration or a startup prerequisite is refused on a verdict (one stderr
    # line, no traceback; an unresolved close during that refusal is reported but
    # keeps code 3); 5 when startup met only transients until ready_wait ran out
    # (one stderr line; restarted by the service manager); 2 when a producer
    # outlived its bounded join after serving; 4 when clock evidence production
    # was lost while serving (F-PROD-5; it wins over 2).
    try:config=load_api_config(args.config)
    except ConfigRefused as error:
        sys.stderr.write("relaybrain-pg-source refused configuration: "+str(error)+chr(10));sys.exit(3)
    config=apply_sibling_ingest_categories(config, args.config)
    service=Service(config);code=0
    try:
        app=service.build()
        serve(app,config.server_host,config.server_port,service)
        if service.fatal is not None:code=EXIT_EVIDENCE_LOST
    except StartupNotReady as error:
        code=EXIT_NOT_READY
        sys.stderr.write("relaybrain-pg-source refused to start: not ready within ready_wait: %s; exiting with code %d so"
                         " that the service manager restarts it%s"%(error,EXIT_NOT_READY,chr(10)))
    except StartupRefused as error:
        code=3;sys.stderr.write("relaybrain-pg-source refused to start: "+str(error)+chr(10))
    finally:
        if not service.close():
            sys.stderr.write("relaybrain-pg-source: a producer outlived its bounded join; resources left to process termination"+chr(10))
            code=code or 2
    if code:sys.exit(code)

if __name__=="__main__":main()
