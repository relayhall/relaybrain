import os
"""Inactive PostgreSQL API construction. No entrypoint, migration or fallback.

The separately supervised lifecycle singleton is never owned by an API replica.
Deployment role and trusted clock collectors remain separate activation gates.
"""
from contextlib import contextmanager
from threading import Lock
from time import monotonic
from .foundation.postgres.runtime_config import Resources

class Unavailable(RuntimeError):pass

class PinnedChannels:
    """Pre-acquired connections: request admission does not contact a pool.

    Startup/close own the pool operations. Closing with borrowed leases refuses
    to dispose resources; caller drains ASGI work and retries close.
    """
    def __init__(self,pool,count,timeout):
        self.pool=pool;self.lock=Lock();self.available=[];self.borrowed=0;self.closed=False
        end=monotonic()+timeout
        try:
            for _ in range(count):
                remaining=end-monotonic()
                if remaining<=0:raise TimeoutError("channel warmup")
                self.available.append(pool.getconn(timeout=remaining))
        except BaseException:
            for connection in self.available:pool.putconn(connection)
            self.available=[];raise
    def try_checkout(self):
        # No lease exists until __enter__: ChannelSamples may discard a slow
        # callback result without entering its context manager.
        @contextmanager
        def lease():
            if not self.lock.acquire(False):raise Unavailable("channel contention")
            try:
                if self.closed or not self.available:raise Unavailable("channel unavailable")
                connection=self.available.pop();self.borrowed+=1
            finally:self.lock.release()
            try:yield connection
            finally:
                with self.lock:
                    self.borrowed-=1
                    self.available.append(connection)
        return lease()
    def close(self):
        with self.lock:
            self.closed=True
            if self.borrowed:raise Unavailable("channel work still active")
            available,self.available=self.available,[]
        for connection in available:self.pool.putconn(connection)

class Pools:
    """Actual psycopg pools; optional factory is for isolated constructor tests."""
    def __init__(self,content_conninfo,channel_conninfo,resources=Resources(),*,timeout=5.0,factory=None):
        resources.validate()
        if not 0<timeout<=30:raise ValueError("startup deadline")
        if factory is None:
            from psycopg_pool import ConnectionPool
            factory=ConnectionPool
        self.content=None;self.channel=None;self.pinned=None;self.closed=False
        end=monotonic()+timeout
        try:
            self.content=factory(content_conninfo,min_size=resources.content,max_size=resources.content,
                max_waiting=32,timeout=5.0,open=False)
            self.channel=factory(channel_conninfo,min_size=resources.channel,max_size=resources.channel,
                max_waiting=1,timeout=2,open=False)
            for pool in (self.content,self.channel):
                remaining=end-monotonic()
                if remaining<=0:raise TimeoutError("pool startup")
                pool.open(wait=True,timeout=remaining)
            self.pinned=PinnedChannels(self.channel,resources.channel,end-monotonic())
        except BaseException:
            if self.pinned:self.pinned.close()
            for pool in (self.channel,self.content):
                if pool is not None:pool.close()
            raise
    def checkout(self):
        if self.closed:raise Unavailable("runtime closing")
        return self.content.connection(timeout=5.0)
    def close(self):
        self.closed=True
        if self.pinned:self.pinned.close()
        for pool in (self.channel,self.content):
            if pool is not None:pool.close()

class _GovernorGuardianBridge:
    """Minimal Guardian adapter for Governor on PG-backed :8769 (zero SQLite audit fallback)."""
    def __init__(self,guardian,checkout,deployment,chain,repository):
        from .foundation.postgres.native import admit_claims
        self._guardian=guardian;self._admit=admit_claims
        self.keys=guardian.keys;self.issuer=guardian.issuer;self.audience=guardian.audience
        self._checkout=checkout;self._deployment=deployment;self._chain=chain;self._repository=repository
    def verify(self,assertion,tool="verify"):
        admitted=self._admit(self._guardian,assertion)
        return {"sub":admitted.claims.subject,"iss":admitted.claims.issuer,"aud":list(admitted.audiences),
                "grp":list(admitted.claims.groups),"adm":admitted.admin,"_admitted":admitted}
    def verify_write(self,assertion,op):
        return self._guardian.verify_write(assertion,op)


class Constructed:
    """Owns API resources only. Drain the server before calling close.

    Source workers may outlive request cancellation; shutdown waits for them
    before closing database connections. Hung work requires process termination,
    not disposal/reuse of connections still in use.
    """
    def __init__(self,source,pools,monitor,*,governor=None,notes_driver=None,stats_control=None,enable_mcp=None,cas_backend=None,governor_pool=None,owns_governor_pool=False):
        from .foundation.postgres.native import application
        self.source=source;self.pools=pools;self.monitor=monitor
        self.governor=governor;self.cas_backend=cas_backend
        self.governor_pool=governor_pool;self.owns_governor_pool=bool(owns_governor_pool)
        self.app=application(source,governor=governor,notes_driver=notes_driver,stats_control=stats_control,enable_mcp=enable_mcp)
    def close(self):
        self.monitor.invalidate()
        if self.source.ready is not None:self.source.ready.close()
        for d in self.source.drivers:
            if hasattr(d,"close"):
                try:d.close()
                except Exception:pass
        self.source.dispatch.pool.shutdown(wait=True,cancel_futures=False)
        if self.cas_backend is not None:
            try:self.cas_backend.close()
            except Exception:pass
        if self.governor_pool is not None and self.owns_governor_pool:
            try:self.governor_pool.close()
            except Exception:pass
        self.pools.close()

def _build_drivers(pools,deployment,chain,capability_mode,drivers_config,kf_config,pg_auth,categories,embedder_config=None):
    from .foundation.postgres.lexical import LexicalDriver
    base_cats=list(categories)
    if drivers_config is None and kf_config is None and embedder_config is None:
        return [LexicalDriver(deployment.id,pools.content,chain=chain if capability_mode else None)],base_cats
    drivers=[];kf_added=False
    entries=list(drivers_config) if drivers_config is not None else [{"type":"lexical"}]
    if embedder_config is not None and not any(e.get("type")=="vector" for e in entries):
        entries.append({"type":"vector","embedder_url":embedder_config["endpoint"],"timeout_seconds":embedder_config.get("timeout_seconds",2.0)})
    if kf_config is not None and not any(e.get("type")=="kf" for e in entries):
        entries.append({"type":"kf"})
    for d in entries:
        kind=d["type"]
        if kind=="lexical":
            drivers.append(LexicalDriver(deployment.id,pools.content,chain=chain if capability_mode else None))
        elif kind=="vector":
            from .foundation.postgres.vector_search import VectorDriver
            vdrv=VectorDriver(deployment.id,pools.content,chain=chain if capability_mode else None,direct=not capability_mode)
            e_url=d.get("embedder_url") or (embedder_config["endpoint"] if embedder_config else None)
            e_fn=d.get("embed_fn")
            if e_url or e_fn or d.get("auto_embed"):
                from .foundation.postgres.semantic_query import NativeSemanticQueryDriver
                t_sec=float(d.get("timeout_seconds",(embedder_config or {}).get("timeout_seconds",2.0)))
                ca_f=d.get("ca_file") or (embedder_config or {}).get("ca_file")
                key_f=d.get("api_key_file") or (embedder_config or {}).get("api_key_file")
                drivers.append(NativeSemanticQueryDriver(deployment.id,pools.content,vdrv,chain=chain if capability_mode else None,embedder_url=e_url,timeout_seconds=t_sec,embed_fn=e_fn,ca_file=ca_f,api_key_file=key_f))
            else:
                drivers.append(vdrv)
        elif kind=="keyword-only":
            # E1121/E1126: no embedder by choice; the semantic leg answers the explicit keyword fallback.
            if set(d)!={"type"} or embedder_config is not None or any(e.get("type")=="vector" for e in entries):
                raise ValueError("keyword-only driver takes no settings and excludes a vector driver or embedder")
            from .foundation.postgres.semantic_query import KeywordOnlySemanticLeg
            drivers.append(KeywordOnlySemanticLeg())
        elif kind=="kf":
            from .drivers.fabric import KnowledgeFabricDriver,CATEGORIES as KF_CATEGORIES,ATTACHMENT_CATEGORY
            settings={**(kf_config or {}),**{k:v for k,v in d.items() if k!="type"}}
            if ATTACHMENT_CATEGORY in categories and "attachments_enabled" not in settings:
                settings["attachments_enabled"]=True
            if settings.get("attachments_enabled") is True and ATTACHMENT_CATEGORY not in categories:
                raise ValueError("kf attachments require kf:attachment category")
            kf_drv=KnowledgeFabricDriver.from_config(pg_auth,deployment.id,settings)
            drivers.append(kf_drv);kf_added=True
        elif kind=="qdrant-fixture":
            from .drivers.read import QdrantDriver
            vectors=d["query_vectors"]
            drivers.append(QdrantDriver(d["url"],d["collection"],d.get("compartments"),lambda q,v=vectors:v.get(q)))
        else:
            raise ValueError("unsupported driver: "+kind)
    if kf_added:
        from .drivers.fabric import CATEGORIES as KF_CATEGORIES
        for cat in KF_CATEGORIES:
            if cat not in base_cats:base_cats.append(cat)
    return drivers,base_cats

def build_native(*,pools,deployment,chain,public_keys,channel_secret,cas,categories,bounds,monitor,capability_mode=False,
                 login=None,document_erasure=False,cas_backend=None,drivers_config=None,kf_config=None,
                 governor_config=None,embedder_config=None,query_rules=None,enable_mcp=False,
                 governor_connect=None,governor_pool=None,governor_conninfo=None,clamav_config=None,codemap_config=None):
    """Unified PostgreSQL native builder for Wave A3 and [C11]."""
    from .security import Guardian
    from .foundation.postgres.channel_samples import ChannelSamples
    from .foundation.postgres.clock_monitor import DisciplineMonitor
    from .foundation.postgres.native import Source
    if type(pools) is not Pools or type(monitor) is not DisciplineMonitor or monitor.bounds!=bounds:
        raise ValueError("reviewed runtime components")
    readiness=None;created_gov_pool=None
    try:
        sink=ChannelSamples(deployment.id,chain,pools.pinned.try_checkout)
        guardian=Guardian(None,public_keys,deployment.issuer,deployment.audience,channel_secret,channel_sink=sink)
        if type(capability_mode) is not bool:raise ValueError("capability mode")
        from .foundation.postgres.native_repository import NativeRepository
        repository=NativeRepository(deployment.id,chain) if capability_mode else None
        pg_read_auth=None
        if kf_config is not None or governor_config is not None or (drivers_config and any(d.get("type")=="kf" for d in drivers_config)):
            from .foundation.postgres.governor_authority import PgGovernorAuthority
            pg_read_auth=PgGovernorAuthority(deployment.id,deployment.issuer,deployment.audience,pools.checkout,chain=chain)
        drivers,eff_categories=_build_drivers(pools,deployment,chain,capability_mode,drivers_config,kf_config,pg_read_auth,categories,embedder_config=embedder_config)
        notes_driver=next((d for d in drivers if getattr(d,"notes",None) is not None),None)
        if notes_driver is None:
            from .foundation.postgres.notes_adapter import NativePgNotesDriver
            notes_driver=NativePgNotesDriver(deployment.id,pools.content,chain=chain if capability_mode else None)
        from .foundation.postgres.readiness import Readiness
        readiness=Readiness(pools,repository,monitor,login=login,cas=cas if cas_backend is None else None,cas_backend=cas_backend) if repository is not None else None
        from .foundation.postgres.notes import declared_categories
        governor=None
        cm_client=None;cm_on=False;cm_secret_err=None
        if isinstance(codemap_config,dict) and codemap_config.get("enabled") is True:
            from .foundation.postgres.codemap_client import CodemapSecretInvalidError,CodemapUdsClient,load_codemap_hmac_secret
            cm_on=True
            sec_file=codemap_config.get("hmac_secret_file") or os.environ.get("CODEMAP_GUARDIAN_HMAC_SECRET_FILE","")
            try:
                hmac_sec=load_codemap_hmac_secret(sec_file)
                cm_client=CodemapUdsClient(
                    socket_path=codemap_config.get("guardian_socket") or "/run/relaybrain-codemap/codemap-guardian.sock",
                    deployment_id=deployment.id,
                    hmac_secret=hmac_sec,
                    timeout_seconds=float(codemap_config.get("timeout_seconds",5.0)),
                    expected_supervisor_uid=codemap_config.get("expected_supervisor_uid"),
                )
            except CodemapSecretInvalidError as err:
                cm_secret_err=err.path_label
        if cm_on and "relaybrain:codemap" not in eff_categories:
            eff_categories=list(eff_categories)+["relaybrain:codemap"]
        source=Source(guardian,deployment,chain,pools.checkout,cas or ".",drivers,declared_categories(eff_categories),bounds,monitor,
            repository=repository,ready=readiness,document_erasure=document_erasure,
            notes_driver=notes_driver,stats_control=pg_read_auth,query_rules=query_rules,enable_mcp=enable_mcp,cas_backend=cas_backend,
            codemap_client=cm_client,with_codemap=cm_on,codemap_secret_error=cm_secret_err)
        if governor_config is not None:
            from .foundation.postgres.governor_authority import PgGovernorAuthority
            from .drivers.fabric import KnowledgeFabricDriver
            from .governor import Governor
            if governor_pool is pools.content or governor_connect is pools.checkout:
                raise ValueError("governor requires distinct governor login connection (RB-11)")
            if governor_connect is not None:
                gov_connect=governor_connect
            elif governor_pool is not None:
                gov_connect=lambda p=governor_pool: p.connection(timeout=2)
            elif governor_conninfo is not None:
                from psycopg_pool import ConnectionPool
                created_gov_pool=ConnectionPool(governor_conninfo,min_size=1,max_size=2,max_waiting=2,timeout=2,open=True)
                gov_connect=lambda p=created_gov_pool: p.connection(timeout=2)
            else:
                raise ValueError("governor requires distinct governor_connect, governor_pool, or governor_conninfo (RB-11)")
            pg_gov_auth=PgGovernorAuthority(deployment.id,deployment.issuer,deployment.audience,gov_connect)
            kf=[d for d in drivers if isinstance(d,KnowledgeFabricDriver)]
            if governor_config.get("target")!="native" and len(kf)!=1:
                raise ValueError("governor requires one kf driver")
            if len(kf)>1:raise ValueError("governor allows at most one kf driver")
            gov_guard=_GovernorGuardianBridge(guardian,pools.checkout,deployment,chain,repository)
            governor=Governor(pg_gov_auth,gov_guard,source,kf[0] if kf else None,governor_config,cas_backend=cas_backend,clamav_config=clamav_config)
            source.governor=governor
            if hasattr(governor,"descriptor_write") and "document" in (governor.descriptor_write().get("kinds") or ()):
                from .foundation.postgres.native import LARGE_MEDIA_CATEGORY
                if LARGE_MEDIA_CATEGORY not in source.categories:
                    source.categories=source.categories|frozenset((LARGE_MEDIA_CATEGORY,))
        eff_gov_pool=created_gov_pool if created_gov_pool is not None else governor_pool
        return Constructed(source,pools,monitor,governor=governor,notes_driver=notes_driver,stats_control=pg_read_auth,
            enable_mcp=True if enable_mcp else None,cas_backend=cas_backend,governor_pool=eff_gov_pool,
            owns_governor_pool=(created_gov_pool is not None))
    except BaseException:
        if readiness is not None:readiness.close()
        if created_gov_pool is not None:
            try:created_gov_pool.close()
            except Exception:pass
        pools.close();raise
