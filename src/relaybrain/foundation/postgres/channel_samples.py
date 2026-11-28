"""Fixed-cardinality sampling; no raw channel data, implicit connection or worker."""
from dataclasses import dataclass
from threading import Lock
from time import monotonic
from uuid import uuid4
from .access_encoding import uuid, require, MAX_INT
from .transaction_bridge import _require_idle, _NamedCursor

@dataclass(frozen=True)
class Sample:
    deployment: str
    chain: str
    id: str
    count: int

def store_sample(connection, sample):
    """Supplied idle channel login; requires separately provisioned channel capability."""
    _require_idle(connection)
    uuid(sample.deployment);uuid(sample.chain);uuid(sample.id)
    require(type(sample.count) is int and 1<=sample.count<=MAX_INT,"sample count")
    with connection.transaction():
        with connection.cursor() as c:
            c.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
            c.execute("SET LOCAL statement_timeout='100ms'")
            c.execute("SET LOCAL lock_timeout='25ms'")
            c.execute("SET LOCAL idle_in_transaction_session_timeout='100ms'")
            c.execute("SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off' AS ready")
            require(_NamedCursor(c).fetchone()=={"ready":True},"sample primary")
            c.execute("SELECT rb_access.store_channel_sample(%s,%s,%s,%s) AS stored",
                (sample.deployment,sample.chain,sample.id,sample.count))
            result = _NamedCursor(c).fetchone()
            require(result == {"stored": True} and type(result["stored"]) is bool,
                    "sample capability acknowledgement")
    _require_idle(connection)
    return True

class ChannelSamples:
    """try_checkout must be nonblocking and return a context manager or None.

    The isolated application supplies the bounded checkout; no socket/pool is
    created here. Unknown commits retain exactly the same sample for read-back.
    """
    def __init__(self,deployment,chain,try_checkout,*,clock=monotonic):
        self.deployment=uuid(deployment);self.chain=uuid(chain)
        self.checkout=try_checkout;self.clock=clock;self.lock=Lock()
        self.pending=0;self.sample=None;self.active=False;self.next=0.0
    def reject(self):
        with self.lock:
            self.pending=min(MAX_INT,self.pending+1)
            now=self.clock()
            if self.active or now<self.next:return
            self.next=now+60;self.active=True
            if self.sample is None:
                self.sample=Sample(self.deployment,self.chain,str(uuid4()),self.pending)
                self.pending=0  # snapshot owns these counts; concurrent arrivals stay separate
            sample=self.sample
        ack=False
        try:
            start=self.clock();checkout=self.checkout()
            if self.clock()-start>.025 or checkout is None:return
            with checkout as connection:ack=store_sample(connection,sample) is True
        except Exception:
            pass  # Still refuse; retain snapshot/count, including ambiguous commit.
        finally:
            with self.lock:
                if ack:
                    self.sample=None
                self.active=False
