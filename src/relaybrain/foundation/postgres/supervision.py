"""Supervised split-producer clock evidence loop. Inactive until an entrypoint starts it.

Faithful port of the isolated harness pattern that passed 20/20 against a
disposable TLS PostgreSQL (private evidence: readiness-unix-transport-harness/
probe.py, sha256 39d39b69cc1aab27a4132a6542b6b6978e433660854bc86c7ad4e8f0811395b5,
receipt rb-driver-157bb8abdb2e-receipt.json). Line numbers below cite that file.

Two trusted in-process producers feed one DisciplineMonitor:

* the host loop runs HostCollector.collect on a fixed cadence and records the
  newest synchronized host observation (probe.py 168-185);
* the primary loop associates that host observation with the exact configured
  local primary through local_primary and publishes the pair (probe.py 186-202).

Any collector failure, association failure, timeout, identity change or stop
invalidates the monitor before another observation can be published
(probe.py 166-167, 326-328). Requests and JSON configuration never reach this
module; the monitor remains an evidence consumer. Nothing here extends the
250 ms observation validity or adds grace: a paused or failed producer lets
readiness expire naturally (probe.py 299-305).

Recovery (K1 production finding F-PROD-5). Given an AssociationLink
(association.py), the primary loop takes its connection from the link before
every sample and hands the outcome back after it: the connection is kept only
while it is proven usable (IDLE, no driver transaction block, and after a
failed sample a fresh probe block that answers), otherwise it is dropped and
re-opened under the pinned identity with a bounded backoff, so no transaction
is ever held between samples. A watchdog thread ends the
supervisor (fatal) when no association has completed for EVIDENCE_DEADLINE
seconds while one was wanted, and the primary loop ends it at once when a
re-opened session fails its identity pins; the owner's on_fatal then exits the
process non-zero, so that its service manager restarts it and the loss is
visible. Host-clock failures are not counted: they leave nothing to associate,
and a restart cannot synchronize the host clock.

Paired mode (Solo-Compose profile, D1 §3.1). Given `paired` (clockd_client.ClockdEvidence.sample), there is no
host loop: one loop runs the begin/end exchange, which yields the host and the primary observation of the same
sample, and publishes the pair. A failure after a valid host part (the exception carries it as `clock_host`) counts
the host as present for the watchdog, so a primary that stays unavailable (a re-created container) ends the
supervisor after the evidence deadline and the restarted process resolves the new identity.
"""
from collections import deque
from dataclasses import dataclass
import re
import threading
import time
from .association import AssociationLink, AssociationPinsRefused
from .clock_collector import TTL_NS, local_primary
from .clock_monitor import DisciplineMonitor, Observation

# Seconds without a completed primary association, while one was wanted, before the supervisor ends as fatal.
# It outlasts every server-side end of a stuck association session in the production postgresql.conf, so that
# in-process recovery always runs first: the longest is idle_in_transaction_session_timeout = 60 s (statement and
# lock timeouts are 0 there; the association's own SET LOCAL bounds are 100 ms and 25 ms). The other 30 s leave
# room for several re-open attempts after such an end (association.BACKOFF caps at 5 s; connect_timeout <= 10 s).
EVIDENCE_DEADLINE = 90.0
# Host evidence counts as present while its newest synchronized sample is younger than this (20 host intervals).
HOST_PRESENT_NS = 1_000_000_000

class SupervisionRefused(ValueError):
    """Construction or start refused; nothing was published."""

@dataclass(frozen=True)
class PrimaryAssociation:
    """Exact configured local primary identity (probe.py 194: container, network, address, stamp)."""
    container_id: str
    network_id: str
    address: str
    postmaster: str
    def validate(self):
        if not (type(self.container_id) is str and re.fullmatch("[0-9a-f]{64}",self.container_id)):
            raise SupervisionRefused("container identity")
        if not (type(self.network_id) is str and re.fullmatch("[0-9a-f]{64}",self.network_id)):
            raise SupervisionRefused("network identity")
        if not (type(self.address) is str and 1<=len(self.address)<=64 and re.fullmatch("[0-9a-fA-F.:]+",self.address)):
            raise SupervisionRefused("primary address")
        if not (type(self.postmaster) is str and 1<=len(self.postmaster)<=128):
            raise SupervisionRefused("postmaster incarnation")
        return self
    @property
    def identity(self):
        # probe.py 162 and clock_collector.local_primary: container ID plus postmaster start.
        return self.container_id+":"+self.postmaster

class ClockSupervisor:
    """One host loop, one primary loop, one monitor; stoppable and bounded.

    The dedicated association connection is opened and closed by the owner
    (probe.py 187 opened it inside the thread; here the entrypoint owns it so
    that shutdown order is explicit). It must stay idle and non-autocommit.
    With a link (association.AssociationLink, owning that connection) the
    primary loop recovers it; without one it is used as given, unrecovered.
    """
    def __init__(self,monitor,collector,association,connection,*,associate=local_primary,
                 host_interval=.05,primary_interval=.005,idle_wait=.01,paused_wait=.02,join_timeout=2.0,
                 link=None,evidence_deadline=EVIDENCE_DEADLINE,on_fatal=None,log=None,paired=None):
        if type(monitor) is not DisciplineMonitor:raise SupervisionRefused("reviewed monitor")
        if not hasattr(collector,"collect") or not hasattr(collector,"identity"):raise SupervisionRefused("host collector")
        if type(association) is not PrimaryAssociation:raise SupervisionRefused("primary association")
        association.validate()
        # Identity is pinned at construction: the monitor only ever accepts this
        # collector domain and this primary incarnation (probe.py 162).
        if monitor.identities!=(collector.identity,association.identity):raise SupervisionRefused("clock identity")
        for value in (host_interval,primary_interval,idle_wait,paused_wait):
            if type(value) not in (int,float) or not 0<value<=TTL_NS/1e9:raise SupervisionRefused("supervision interval")
        if type(join_timeout) not in (int,float) or not 0<join_timeout<=10:raise SupervisionRefused("join bound")
        if link is not None and (type(link) is not AssociationLink or link.connection is not connection):
            raise SupervisionRefused("association link")
        if type(evidence_deadline) not in (int,float) or not .05<=evidence_deadline<=600:
            raise SupervisionRefused("evidence deadline")
        if on_fatal is not None and not callable(on_fatal):raise SupervisionRefused("fatal callback")
        if paired is not None and not callable(paired):raise SupervisionRefused("paired evidence")
        self.paired=paired
        self.monitor=monitor;self.collector=collector;self.association=association
        self.connection=connection;self.associate=associate
        self.link=link;self.evidence_deadline=evidence_deadline;self.on_fatal=on_fatal;self.log=log
        self.watch_interval=min(.5,evidence_deadline/4)
        self.host_interval=host_interval;self.primary_interval=primary_interval
        self.idle_wait=idle_wait;self.paused_wait=paused_wait;self.join_timeout=join_timeout
        self.stop_event=threading.Event();self.lock=threading.Lock()
        # probe.py 165: shared evidence state under one lock.
        # progress_ns: the last completed association, or the last moment none was wanted (paused, or no
        # synchronized host sample within HOST_PRESENT_NS). host_ns: the newest synchronized host sample.
        self.state={"host":None,"generation":0,"paused":False,"publications":0,"progress_ns":time.monotonic_ns(),
                    "host_ns":None,"fatal":None,"failing":None}
        self.errors=deque(maxlen=64);self.workers=();self.started=False
    # probe.py 166-167
    def _invalidate_locked(self):
        self.state["generation"]+=1;self.state["host"]=None;self.monitor.invalidate()
    def invalidate(self):
        with self.lock:self._invalidate_locked()
    def _record(self,phase,error):
        # Type only; never the message, which may quote command output or paths.
        self.errors.append((phase,type(error).__name__))
    def _say(self,line):
        if self.log is not None:
            try:self.log("relaybrain-pg-source: "+line)
            except Exception:pass
    def _fatal(self,reason):
        """End the producers for good; evidence stays invalid; the owner exits the process (on_fatal)."""
        with self.lock:
            if self.state["fatal"] is not None:return
            self.state["fatal"]=reason;self._invalidate_locked()
        self.stop_event.set()
        self._say("clock evidence producer lost: "+reason)
        if self.on_fatal is not None:
            try:self.on_fatal(reason)
            except Exception as error:self._record("fatal",error)
    def _outcome(self,error):
        # One line when a run of failed samples starts, one when the run's failures turn to an error type not yet
        # seen in that run (bounded by the number of distinct types, never one per sample), and one when an
        # association completes again. failing = [started, failed samples, types seen in order, last type].
        now=time.monotonic();kind=type(error).__name__ if error is not None else None;new_kind=False
        with self.lock:
            failing=self.state["failing"]
            if error is not None and failing is None:self.state["failing"]=[now,1,[kind],kind]
            elif error is not None:
                failing[1]+=1;failing[3]=kind
                if kind not in failing[2]:failing[2].append(kind);new_kind=True
            elif failing is not None:self.state["failing"]=None
            count=failing[1] if failing is not None else 0
        if error is not None and failing is None:
            self._say("clock association sample failed (%s); evidence invalid until a sample succeeds"%kind)
        elif new_kind:
            self._say("clock association samples now fail with %s (after %d failed sample(s) in this run, types %s)"
                      %(kind,count,",".join(failing[2])))
        elif error is None and failing is not None:
            counts=self.link.counts if self.link is not None else {}
            self._say("clock association recovered after %d failed sample(s) in %.2f s (probed %d, dropped %d, re-opened %d in total)"
                      %(failing[1],now-failing[0],counts.get("probed",0),counts.get("dropped",0),counts.get("reopened",0)))
    def _last_failure(self):
        with self.lock:
            failing=self.state["failing"]
            return ("last failure "+failing[3]) if failing is not None else "no sample failed: one is still running"
    # probe.py 168-185
    def _host_loop(self):
        stop=self.stop_event;state=self.state
        while not stop.is_set():
            started=time.monotonic_ns()
            with self.lock:paused=state["paused"]
            if paused:stop.wait(self.paused_wait);continue
            try:
                host=self.collector.collect()
                with self.lock:
                    if stop.is_set():break
                    if not host.synchronized:self._invalidate_locked()
                    else:state["host"]=host;state["host_ns"]=time.monotonic_ns()
            except Exception as error:
                with self.lock:self._invalidate_locked()
                self._record("host",error)
            stop.wait(max(0,self.host_interval-(time.monotonic_ns()-started)/1e9))
    # probe.py 186-202, plus the association recovery (F-PROD-5)
    def _primary_loop(self):
        stop=self.stop_event;state=self.state;link=self.link
        while not stop.is_set():
            with self.lock:
                host=state["host"];generation=state["generation"];paused=state["paused"]
            if host is None or paused:stop.wait(self.idle_wait);continue
            failure=None
            try:
                connection=self.connection if link is None else link.current()
                primary=self.associate(self.association.container_id,self.association.network_id,
                    self.association.address,self.association.postmaster,connection,host)
                with self.lock:
                    state["progress_ns"]=time.monotonic_ns()
                    if (not stop.is_set() and not state["paused"] and generation==state["generation"]
                            and time.monotonic_ns()<host.valid_until_ns):
                        self.monitor.update(host,primary);state["publications"]+=1
            except AssociationPinsRefused as error:
                with self.lock:self._invalidate_locked()
                self._record("primary",error)
                self._fatal("a re-opened association session failed its identity pins ("+str(error)+")")
                break
            except Exception as error:
                failure=error
                with self.lock:self._invalidate_locked()
                self._record("primary",error)
            finally:
                # Never hold a transaction between samples (idle_in_transaction_session_timeout).
                if link is not None:
                    try:link.settle(failure)
                    except Exception as error:self._record("settle",error)
            self._outcome(failure)
            stop.wait(self.primary_interval)
    # Paired mode: the begin/end exchange yields both observations of one sample (D1 §3.1).
    def _paired_loop(self):
        stop=self.stop_event;state=self.state;link=self.link;a=self.association
        while not stop.is_set():
            with self.lock:
                generation=state["generation"];paused=state["paused"]
            if paused:stop.wait(self.paused_wait);continue
            failure=None
            try:
                connection=self.connection if link is None else link.current()
                host,primary=self.paired(a.container_id,a.network_id,a.address,a.postmaster,connection)
                with self.lock:
                    now=time.monotonic_ns();state["progress_ns"]=now
                    if not host.synchronized:self._invalidate_locked()
                    else:
                        state["host_ns"]=now
                        if (not stop.is_set() and not state["paused"] and generation==state["generation"]
                                and now<host.valid_until_ns):
                            self.monitor.update(host,primary);state["publications"]+=1
            except AssociationPinsRefused as error:
                with self.lock:self._invalidate_locked()
                self._record("primary",error)
                self._fatal("a re-opened association session failed its identity pins ("+str(error)+")")
                break
            except Exception as error:
                failure=error;host=getattr(error,"clock_host",None)
                with self.lock:
                    if type(host) is Observation and host.synchronized:state["host_ns"]=time.monotonic_ns()
                    self._invalidate_locked()
                self._record("primary",error)
            finally:
                if link is not None:
                    try:link.settle(failure)
                    except Exception as error:self._record("settle",error)
            self._outcome(failure)
            stop.wait(self.primary_interval)
    def _watchdog_loop(self):
        stop=self.stop_event;state=self.state;deadline_ns=int(self.evidence_deadline*1e9)
        while not stop.wait(self.watch_interval):
            now=time.monotonic_ns()
            with self.lock:
                if state["paused"] or state["host_ns"] is None or now-state["host_ns"]>HOST_PRESENT_NS:
                    state["progress_ns"]=now  # nothing to associate: not a lost producer
                stalled=now-state["progress_ns"]
            if stalled>deadline_ns:
                self._fatal("no primary association completed for %.1f s (bound %.1f s; %s)"
                            %(stalled/1e9,self.evidence_deadline,self._last_failure()))
                break
    def start(self):
        with self.lock:
            if self.started or self.stop_event.is_set():raise SupervisionRefused("supervisor already used")
            self.started=True
        # probe.py 203-204. Daemon threads: a hung collector must never block
        # process termination, which is the final supervisor action.
        with self.lock:self.state["progress_ns"]=time.monotonic_ns()
        if self.paired is not None:
            self.workers=(threading.Thread(target=self._paired_loop,name="rb-clock-paired",daemon=True),
                          threading.Thread(target=self._watchdog_loop,name="rb-clock-watchdog",daemon=True))
        else:
            self.workers=(threading.Thread(target=self._host_loop,name="rb-clock-host",daemon=True),
                          threading.Thread(target=self._primary_loop,name="rb-clock-primary",daemon=True),
                          threading.Thread(target=self._watchdog_loop,name="rb-clock-watchdog",daemon=True))
        for worker in self.workers:worker.start()
        return self
    # probe.py 205-207
    def wait_ready(self,timeout):
        if type(timeout) not in (int,float) or not 0<timeout<=30:raise SupervisionRefused("ready wait bound")
        end=time.monotonic()+timeout
        while not self.stop_event.is_set():
            if self.monitor() is True:return True
            if time.monotonic()>=end:break
            time.sleep(.02)
        return False
    # probe.py 299 and 306: producers idle; existing evidence expires by itself.
    def pause(self):
        with self.lock:self.state["paused"]=True
    def resume(self):
        with self.lock:self.state["paused"]=False
    # probe.py 326-330
    def stop(self):
        self.stop_event.set()
        with self.lock:self._invalidate_locked()
        for worker in self.workers:worker.join(self.join_timeout)
        return not self.alive()
    def alive(self):
        return any(worker.is_alive() for worker in self.workers)
    def snapshot(self):
        with self.lock:
            return {"generation":self.state["generation"],"publications":self.state["publications"],
                    "paused":self.state["paused"],"has_host":self.state["host"] is not None,
                    "errors":len(self.errors),"alive":self.alive(),"fatal":self.state["fatal"]}
    @property
    def fatal(self):
        with self.lock:return self.state["fatal"]
