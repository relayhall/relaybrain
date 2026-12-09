"""Explicit private deployment configuration; never reads human credentials."""
import json,pathlib,os
from .lifecycle import Lifecycle
from .refresh import LifecycleRefresh
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from .control import Control
from .security import Guardian
from .service import Service
from .drivers.read import FTSDriver,QdrantDriver
from .http import application

def build(config_path, *, allow_synthetic_fixture=False):
    config=json.loads(pathlib.Path(config_path).read_text())
    if "lifecycle" not in config and not (allow_synthetic_fixture and config.get("synthetic_fixture") is True):
        raise ValueError("verified lifecycle configuration required")
    # qdrant-fixture answers only its finite synthetic query map. It is refused before any state exists unless
    # the caller passed the bypass, which main() accepts on loopback only and the image entrypoint never passes.
    if not allow_synthetic_fixture and any(isinstance(d,dict) and d.get("type")=="qdrant-fixture" for d in config.get("drivers") or ()):
        raise ValueError("qdrant-fixture is a loopback-only synthetic driver")
    control=Control(config["control_db"])
    secret=pathlib.Path(config["channel_secret_file"]).read_text().strip()
    keys={k:load_pem_public_key(pathlib.Path(v).read_bytes()) for k,v in config["public_key_files"].items()}
    guardian=Guardian(control,keys,config["issuer"],config["audience"],secret)
    refresh = None
    if "lifecycle" in config:
        lc=config["lifecycle"]
        control_keys={k:load_pem_public_key(pathlib.Path(v).read_bytes()) for k,v in lc["public_key_files"].items()}
        reconciler=Lifecycle(control,control_keys,config["issuer"],config["audience"],lc["config_version"])
        initial_ok = reconciler.apply_file(lc["snapshot_file"])
        refresh = LifecycleRefresh(reconciler, lc["snapshot_file"], initial_ok)
    drivers=[]
    for d in config["drivers"]:
        if d["type"]=="fts":drivers.append(FTSDriver(control,d.get("compartments")))
        elif d["type"]=="qdrant-fixture":
            # Explicit finite synthetic query-vector map; no claim of production embedding compatibility.
            # A query text outside the map has no vector (None): the driver answers no candidates, not an outage.
            vectors=d["query_vectors"]
            drivers.append(QdrantDriver(d["url"],d["collection"],d.get("compartments"),lambda q,v=vectors:v.get(q)))
        elif d["type"]=="kf":
            # Knowledge Fabric broker driver. Settings live in the top-level "kf" object (deployment
            # config, never Git); the driver entry may override single keys. The identity map, broker
            # URL and credential FILE PATH are deployment-specific; the credential value is read per call.
            from .drivers.fabric import KnowledgeFabricDriver,CATEGORIES,ATTACHMENT_CATEGORY
            if not set(CATEGORIES)<=set(config["categories"]):raise ValueError("kf driver requires its categories to be declared")
            settings={**(config.get("kf") or {}),**{k:v for k,v in d.items() if k!="type"}}
            if ATTACHMENT_CATEGORY in config["categories"] and "attachments_enabled" not in settings:
                settings["attachments_enabled"]=True
            if settings.get("attachments_enabled") is True and ATTACHMENT_CATEGORY not in config["categories"]:
                raise ValueError("kf attachments require kf:attachment category")
            drivers.append(KnowledgeFabricDriver.from_config(control,config["issuer"],settings))
        else:raise ValueError("unsupported driver")
    service=Service(guardian,config["cas"],drivers,config["categories"])
    if refresh is not None:
        service.lifecycle_refresh = refresh
    if "governor" not in config:
        return application(service)  # without a governor block: exactly the read-only application, as before
    # RB-11 Governor v0: the write path. It writes Knowledge Fabric notes only, through its own relay-class
    # credential (governor.credential_file, never the kf read credential), to the same broker the kf driver
    # reads back from; so it requires exactly one configured kf driver.
    from .drivers.fabric import KnowledgeFabricDriver
    from .governor import Governor
    kf=[d for d in drivers if isinstance(d,KnowledgeFabricDriver)]
    if isinstance(config["governor"],dict) and config["governor"].get("target")=="native":
        # N4 (default store 8.1 [C6]): the native store is the write target, a deployment setting. The Governor keeps
        # this process's authority (its lifecycle store, shared_writers included, E438(4)); a kf driver, if any, keeps
        # its read credential, which the Governor's two store logins may not reuse.
        if len(kf)>1:raise ValueError("governor allows at most one kf driver")
        gov_cfg = dict(config["governor"])
        if isinstance(config.get("documents"), dict) and "documents" not in gov_cfg:
            gov_cfg["documents"] = config["documents"]
        if isinstance(config.get("digester"), dict) and "digester" not in gov_cfg:
            gov_cfg["digester"] = config["digester"]
        if isinstance(config.get("clamav"), dict) and "clamav" not in gov_cfg:
            gov_cfg["clamav"] = config["clamav"]
        return application(service,Governor(control,guardian,service,kf[0] if kf else None,gov_cfg))
    if len(kf)!=1:raise ValueError("governor requires exactly one kf driver")
    gov_cfg=dict(config["governor"])
    if isinstance(config.get("clamav"), dict) and "clamav" not in gov_cfg:
        gov_cfg["clamav"] = config["clamav"]
    return application(service,Governor(control,guardian,service,kf[0],gov_cfg))

def main():
    import argparse,uvicorn
    p=argparse.ArgumentParser();p.add_argument("--config",required=True);p.add_argument("--host",default="127.0.0.1");p.add_argument("--port",type=int,default=8765);p.add_argument("--allow-synthetic-fixture",action="store_true")
    a=p.parse_args()
    if a.allow_synthetic_fixture and a.host not in ("127.0.0.1","::1"):p.error("synthetic fixture bypass is loopback-only")
    uvicorn.run(build(a.config,allow_synthetic_fixture=a.allow_synthetic_fixture),host=a.host,port=a.port,log_level="warning",access_log=False)
