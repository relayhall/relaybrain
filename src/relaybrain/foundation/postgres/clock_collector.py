"""Inactive native-host collector. Fixed read-only commands, no daemon writes."""
from dataclasses import dataclass
from pathlib import Path
import glob,hashlib,json,os,re,selectors,signal,stat,subprocess,time
from threading import Lock
from .clock_monitor import Observation
from .transaction_bridge import _require_idle

TTL_NS=250_000_000
FIELDS=frozenset(("version","modes","state","status","maxerror_us","esterror_us",
    "precision_us","tolerance_scaled_ppm","m0","m1","boot_ns","real_ns"))
# The accepted discipline daemons (D1 C3): exactly one of these units is active. chrony counts only with rtcsync,
# without which it never clears STA_UNSYNC on Linux; ntpd and hosts without systemd are not supported.
TIMESYNCD="systemd-timesyncd.service"
CHRONY_UNITS=("chrony.service","chronyd.service")
DAEMONS=(TIMESYNCD,)+CHRONY_UNITS
CHRONY_CONFIGS=("/etc/chrony/chrony.conf","/etc/chrony.conf")
MAX_CHRONY_FILE=65536
MAX_CHRONY_FILES=64

class ClockUnavailable(RuntimeError):pass
def require(v):
    if not v:raise ClockUnavailable("clock evidence unavailable")

def bounded(argv,deadline,*,limit=4096,pass_fds=()):
    """Fixed command caller; streaming cap bounds output before process exit."""
    require(time.monotonic()<deadline)
    process=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,start_new_session=True,pass_fds=pass_fds,
        env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","SYSTEMD_PAGER":"cat"})
    data=bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout,selectors.EVENT_READ)
            while True:
                left=deadline-time.monotonic();require(left>0)
                require(bool(selector.select(left)))
                chunk=os.read(process.stdout.fileno(),min(4096,limit+1-len(data)))
                if not chunk:break
                data.extend(chunk);require(len(data)<=limit)
        require(process.wait(timeout=max(.001,deadline-time.monotonic()))==0)
        return bytes(data)
    finally:
        if process.poll() is None:
            os.killpg(process.pid,signal.SIGKILL)
            process.wait(timeout=1)
        process.stdout.close()

def check_sample(data):
    """The helper's fields as parse admits them, without the collection bracket (clockd's API client uses it)."""
    require(type(data) is dict and set(data)==FIELDS)
    require(all(type(v) is int and 0<=v<=2**63-1 for v in data.values()))
    require(data["version"]==1 and data["modes"]==0 and data["state"]==0)
    require(not data["status"] & (0x40|0x1000|0x10|0x20))
    require(data["m0"]<=data["m1"])
    return data

def parse(raw,start,end):
    try:
        pairs=json.loads(raw,object_pairs_hook=lambda p:p)
        require(type(pairs) is list and len(pairs)==len(FIELDS))
        data=dict(pairs);require(set(data)==FIELDS and len(data)==len(pairs))
        check_sample(data)
        require(start<=data["m0"]<=data["m1"]<=end and end-data["m0"]<TTL_NS)
        return data
    except (ValueError,TypeError,KeyError):raise ClockUnavailable("clock evidence unavailable") from None

def daemon_blocks(raw):
    """`systemctl show` of DAEMONS: one block per unit, in argument order, separated by one empty line."""
    try:text=raw.decode("ascii")
    except UnicodeDecodeError:raise ClockUnavailable("clock evidence unavailable") from None
    blocks=text.strip("\n").split("\n\n")
    require(len(blocks)==len(DAEMONS))
    units=[]
    for block,asked in zip(blocks,DAEMONS):
        lines=block.split("\n");require(len(lines)==3 and all("=" in line for line in lines))
        values=dict(line.split("=",1) for line in lines)
        require(set(values)=={"Id","ActiveState","InvocationID"})
        # An alias (Debian's chronyd.service for chrony.service) answers with the unit it names.
        require(values["Id"]==asked or (asked in CHRONY_UNITS and values["Id"] in CHRONY_UNITS))
        units.append(values)
    return units

def active_daemon(units):
    """Exactly one active discipline unit (an alias counted once): (unit, InvocationID)."""
    active={}
    for values in units:
        if values["ActiveState"]!="active":continue
        require(re.fullmatch("[0-9a-f]{32}",values["InvocationID"]) is not None)
        require(active.get(values["Id"],values["InvocationID"])==values["InvocationID"])
        active[values["Id"]]=values["InvocationID"]
    require(len(active)==1)
    return next(iter(active.items()))

def _chrony_directives(path,seen):
    require(len(seen)<MAX_CHRONY_FILES);seen.add(path)
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|getattr(os,"O_CLOEXEC",0))
    except OSError:raise ClockUnavailable("chrony configuration unreadable") from None
    try:
        info=os.fstat(fd);require(stat.S_ISREG(info.st_mode) and info.st_size<=MAX_CHRONY_FILE)
        data=os.read(fd,MAX_CHRONY_FILE+1)
    finally:os.close(fd)
    require(len(data)<=MAX_CHRONY_FILE)
    for line in data.decode("utf-8","replace").splitlines():
        words=line.split("#",1)[0].split("!",1)[0].split()
        if not words:continue
        if words[0]=="rtcsync" and len(words)==1:yield "rtcsync"
        elif words[0] in ("include","confdir") and len(words)>=2:
            for target in (words[1:] if words[0]=="confdir" else words[1:2]):
                pattern=target if words[0]=="include" else os.path.join(target,"*.conf")
                require(os.path.isabs(pattern))
                for item in sorted(glob.glob(pattern)):
                    if item not in seen:yield from _chrony_directives(item,seen)

def chrony_rtcsync(paths=CHRONY_CONFIGS):
    """True when the first present chrony configuration (or a file it includes) carries an `rtcsync` directive."""
    for path in paths:
        if os.path.lexists(path):
            return "rtcsync" in set(_chrony_directives(path,set()))
    return False

def overlap(left,right,margin=0):
    return left[0]<=right[1]+margin and right[0]<=left[1]+margin

def observation(data,identity,previous):
    bracket=data["m1"]-data["m0"]
    error=data["maxerror_us"]*1000+data["precision_us"]*1000+bracket
    drift=(data["tolerance_scaled_ppm"]+65535)//65536
    require(drift<=1_000_000)
    current_boot=(data["boot_ns"]-data["m1"],data["boot_ns"]-data["m0"])
    current_real=(data["real_ns"]-data["m1"],data["real_ns"]-data["m0"])
    stable=False
    if previous is not None:
        require(data["m0"]>previous["m1"])
        elapsed=data["m1"]-previous["m0"]
        require(elapsed<TTL_NS)
        old_boot=(previous["boot_ns"]-previous["m1"],previous["boot_ns"]-previous["m0"])
        old_real=(previous["real_ns"]-previous["m1"],previous["real_ns"]-previous["m0"])
        precision=max(data["precision_us"],previous["precision_us"])*1000
        rate=max(drift,(previous["tolerance_scaled_ppm"]+65535)//65536)
        require(overlap(current_boot,old_boot,precision))
        require(overlap(current_real,old_real,(elapsed*rate+999999)//1000000+precision))
        stable=True
    return Observation(identity,data["m0"],data["m0"]+TTL_NS,error,drift,stable)

class HostCollector:
    """One explicit refresh owner. No background loop or runtime registration.

    The discipline daemon is whichever ONE of DAEMONS is active (D1 C3); `service`, when given, must be that one.
    A chrony unit counts only while its configuration carries rtcsync (checked once per invocation)."""
    def __init__(self,helper,helper_sha256,boot_id,service=None,*,chrony_configs=CHRONY_CONFIGS):
        require(Path(helper).is_absolute() and re.fullmatch("[0-9a-f]{64}",helper_sha256))
        require(re.fullmatch("[0-9a-f-]{36}",boot_id) and (service is None or service in DAEMONS))
        self.helper=helper;self.digest=helper_sha256;self.boot=boot_id;self.service=service
        self.chrony_configs=tuple(chrony_configs);self.rtcsync_checked=None
        self.namespace=os.readlink("/proc/self/ns/time")
        require(self.namespace==os.readlink("/proc/self/ns/time_for_children"))
        self.identity=self.boot+"|"+self.namespace
        self.previous=None;self.invocation=None;self.lock=Lock()
        # (unit, InvocationID, sample before or None, sample) of the last successful collect: what clockd serves.
        self.last=None
    def reset(self):self.previous=None;self.invocation=None;self.last=None
    def collect(self):
        require(self.lock.acquire(False))
        try:
            require(os.readlink("/proc/self/ns/time")==self.namespace)
            require(os.readlink("/proc/self/ns/time_for_children")==self.namespace)
            start=time.monotonic_ns();deadline=time.monotonic()+TTL_NS/1e9
            require(Path("/proc/sys/kernel/random/boot_id").read_text().strip()==self.boot)
            def service_identity():
                raw=bounded(["/usr/bin/systemctl","show",*DAEMONS,"--property=Id,ActiveState,InvocationID"],deadline)
                unit,invocation=active_daemon(daemon_blocks(raw))
                require(self.service is None or unit==self.service)
                return unit,invocation
            invocation=service_identity()
            if invocation[0] in CHRONY_UNITS and self.rtcsync_checked!=invocation:
                require(chrony_rtcsync(self.chrony_configs));self.rtcsync_checked=invocation
            fd=os.open(self.helper,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                info=os.fstat(fd)
                require(stat.S_ISREG(info.st_mode) and info.st_size<=1048576 and not info.st_mode&0o022)
                payload=os.read(fd,1048577)
                require(len(payload)==info.st_size and hashlib.sha256(payload).hexdigest()==self.digest)
                raw=bounded(["/proc/self/fd/"+str(fd)],deadline,pass_fds=(fd,))
            finally:os.close(fd)
            require(service_identity()==invocation)
            require(os.readlink("/proc/self/ns/time")==self.namespace)
            require(os.readlink("/proc/self/ns/time_for_children")==self.namespace)
            end=time.monotonic_ns()
            require(Path("/proc/sys/kernel/random/boot_id").read_text().strip()==self.boot)
            data=parse(raw,start,end)
            previous=self.previous if self.invocation==invocation else None
            value=observation(data,self.identity,previous)
            self.previous=data;self.invocation=invocation;self.last=(invocation[0],invocation[1],previous,data)
            return value
        except BaseException:
            self.reset()
            raise
        finally:self.lock.release()

@dataclass(frozen=True)
class PrimarySqlReceipt:
    captured_ns:int
    address:str
    port:int
    postmaster:str

def primary_sql_receipt(connection):
    """Owner-fixture inspection seam; role admission separately unqualified."""
    _require_idle(connection)
    captured=time.monotonic_ns()
    with connection.transaction():
        with connection.cursor() as cursor:
            cursor.execute("SET TRANSACTION READ ONLY")
            cursor.execute("SET LOCAL statement_timeout='100ms'")
            cursor.execute("SET LOCAL lock_timeout='25ms'")
            cursor.execute("SELECT NOT pg_is_in_recovery(),host(inet_server_addr()),inet_server_port(),pg_postmaster_start_time()::text")
            row=cursor.fetchone()
    _require_idle(connection)
    require(row and row[0] is True and type(row[1]) is str and row[2]==5432 and type(row[3]) is str)
    require(time.monotonic_ns()-captured<TTL_NS)
    return PrimarySqlReceipt(captured,row[1],row[2],row[3])


def inspect_local(container_id,deadline):
    """Fixed local Docker read; raw bounded HTTP/1.0, no redirect or retry."""
    require(re.fullmatch("[0-9a-f]{64}",container_id) is not None)
    return docker_get("/containers/"+container_id+"/json",deadline)

DOCKER_SOCKET="/var/run/docker.sock"

def docker_get(path,deadline):
    """One GET on the local Docker socket (never a remote context): raw bounded HTTP/1.0, no redirect or retry.
    `path` is built by the caller from fixed text and validated values only."""
    import socket
    require(type(path) is str and path.startswith("/") and len(path)<=2048 and all(33<=ord(ch)<=126 for ch in path))
    def remaining():
        left=deadline-time.monotonic();require(left>0);return left
    connection=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    try:
        connection.settimeout(remaining());connection.connect(DOCKER_SOCKET)
        request=("GET "+path+" HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n").encode("ascii")
        while request:
            connection.settimeout(remaining());sent=connection.send(request);require(sent>0);request=request[sent:]
        def receive(size):
            connection.settimeout(remaining());data=connection.recv(size);remaining();return data
        raw=b""
        while b"\r\n\r\n" not in raw:
            require(len(raw)<8192)
            part=receive(min(1024,8193-len(raw)));require(bool(part));raw+=part
        header,body=raw.split(b"\r\n\r\n",1);require(len(header)+4<=8192)
        lines=header.split(b"\r\n");require(1<=len(lines)<=65)
        require(all(all(32<=v<=126 for v in line) for line in lines))
        status=lines[0].split(b" ",2);require(len(status)>=2 and status[0] in (b"HTTP/1.0",b"HTTP/1.1") and status[1]==b"200")
        headers={}
        for line in lines[1:]:
            require(b":" in line and not line.startswith((b" ",b"\t")))
            name,value=line.split(b":",1);require(re.fullmatch(rb"[!#$%&'*+.^_\x60|~0-9A-Za-z-]+",name) is not None)
            name=name.lower();require(name not in headers);headers[name]=value.strip()
        require(b"transfer-encoding" not in headers)
        require(headers.get(b"content-encoding",b"identity")==b"identity")
        length=headers.get(b"content-length")
        if length is not None:
            require(re.fullmatch(rb"[0-9]+",length) is not None and len(length)<=6)
            length=int(length);require(length<=65536 and len(body)<=length)
            while len(body)<length:
                part=receive(min(4096,length-len(body)));require(bool(part));body+=part
        else:
            while True:
                require(len(body)<=65536)
                part=receive(min(4096,65537-len(body)))
                if not part:break
                body+=part
            require(len(body)<=65536)
        remaining();return body
    except (OSError,ValueError,TypeError):raise ClockUnavailable("local inspect unavailable") from None
    finally:connection.close()

def local_primary(container_id,network_id,address,postmaster,connection,host_observation):
    """Trusted host operator only. Explicit local Docker socket; no remote context.

    Actual SQL runs between both process/container inspections.
    No API caller may construct/pass this trust input. Service roles are not
    granted Docker access by this library.
    """
    require(type(host_observation) is Observation)
    require(re.fullmatch("[0-9a-f]{64}",container_id) and re.fullmatch("[0-9a-f]{64}",network_id))
    collector_ns=os.readlink("/proc/self/ns/time")
    collector_boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(host_observation.identity==collector_boot+"|"+collector_ns)
    require(os.readlink("/proc/self/ns/time_for_children")==collector_ns)
    start=time.monotonic_ns();deadline=time.monotonic()+TTL_NS/1e9
    require(host_observation.captured_ns<=start<host_observation.valid_until_ns)
    def inspect():
        raw=inspect_local(container_id,deadline)
        d=json.loads(raw);require(type(d) is dict)
        require(d["Id"]==container_id and d["State"]["Running"] is True)
        matches=[n for n in d["NetworkSettings"]["Networks"].values() if n["NetworkID"]==network_id and n["IPAddress"]==address]
        require(len(matches)==1)
        pid=d["State"]["Pid"];require(type(pid) is int and pid>0)
        ns=os.readlink("/proc/"+str(pid)+"/ns/time")
        require(re.fullmatch(r"time:\[[0-9]+\]",ns) is not None)
        require(os.readlink("/proc/self/ns/time")==collector_ns)
        require(os.readlink("/proc/self/ns/time_for_children")==collector_ns)
        proc=Path("/proc/"+str(pid)+"/stat").read_text()
        starttime=proc[proc.rindex(")")+2:].split()[19]
        return (pid,starttime,d["State"]["StartedAt"],ns,collector_ns)
    first=inspect()
    receipt=primary_sql_receipt(connection)
    require(receipt.address==address and receipt.postmaster==postmaster and receipt.port==5432)
    require(inspect()==first)
    require(Path("/proc/sys/kernel/random/boot_id").read_text().strip()==collector_boot)
    now=time.monotonic_ns()
    expiry=min(host_observation.valid_until_ns,receipt.captured_ns+TTL_NS)
    require(now<expiry)
    identity=container_id+":"+postmaster
    return Observation(identity,host_observation.captured_ns,expiry,host_observation.error_ns,
        host_observation.drift_ppm,host_observation.synchronized)

def refresh(monitor,collector,primary_provider):
    """Trusted supervisor supplies reviewed primary inspection, never a flag."""
    monitor.invalidate()
    try:
        host=collector.collect()
        primary=primary_provider(host)
        monitor.update(host,primary)
        return monitor() is True
    except Exception:
        collector.reset();monitor.invalidate();return False
