"""Verified atomic control snapshots; no public control or content-write endpoint."""
import base64,hashlib,json,pathlib,re,time
import jwt
from .control import Denied, ORGANISATION_SCOPE

# 549cc51f (owner rulings E298, E299, E310): the optional top-level `shared_writers` element of the snapshot, the
# shared-area writer list the core governs. Only the organisation scope exists in this release: any other scope
# is refused with its own code, which card ca241314 (per-group shared spaces) widens by extending this tuple.
SHARED_WRITER_SCOPES=(ORGANISATION_SCOPE,)

def verify_shared_writers(value,accounts):
    """Strict shape of `shared_writers` -> {scope: frozenset(account ids)}; any violation raises ValueError.

    A list of {"scope": <one of SHARED_WRITER_SCOPES>, "accounts": [<account id>, ...]} with each scope at most
    once; every id a string, unique in its list, PRESENT in the snapshot's own `accounts` array and active there.
    A violation fails the WHOLE snapshot like every other malformed shape (F3): the caller denies it, so every
    read and every write is refused; nothing falls back to a configured list.
    """
    if not isinstance(value,list):raise ValueError("shared_writers_malformed")
    out={}
    for item in value:
        if not isinstance(item,dict) or set(item)!={"scope","accounts"} or not isinstance(item["scope"],str):raise ValueError("shared_writers_malformed")
        if item["scope"] not in SHARED_WRITER_SCOPES:raise ValueError("shared_writers_scope_unsupported")
        ids=item["accounts"]
        if item["scope"] in out or not isinstance(ids,list):raise ValueError("shared_writers_malformed")
        for ident in ids:
            if not isinstance(ident,str) or ident not in accounts or accounts[ident].get("active") is not True:raise ValueError("shared_writers_malformed")
        if len(set(ids))!=len(ids):raise ValueError("shared_writers_malformed")
        out[item["scope"]]=frozenset(ids)
    return out

# The repository section of the snapshot (core contract lifecycle-repositories-v1, repository map slice RM-1; CodeMap
# v2 slice CM-2a): the optional top-level `repositories` element, one record per exported repository with its read
# grants. Every field of the contract's element schema is checked here; the seven fields the CodeMap core slice
# (RM-1b, design v2 section 4.2) adds are admitted, each optional and typed. PROVISIONAL for those seven: the core
# slice's updated fixture is the authority, and this verifier is re-pinned to it when that slice lands. A violation
# fails the whole snapshot like every other malformed shape. `forge_hosts` and `forge_credentials` are validated alongside `repositories` and projected via `build_codemap_snapshot_slice`.
REPOSITORY_LIMIT=1000          # the contract's hard maximum of repository records per Service
REPOSITORY_GRANT_CAP=100000    # grantCapMaximum; repository grants are counted on their own, never with project grants
REPOSITORY_REQUIRED=frozenset(("id","label","active","enabled","url","branch","interval_hours","quiet_window","credential_ref","grants"))
REPOSITORY_OPTIONAL=frozenset(("owner_principal_id","project_id","registrant","branch_mode","extra_branches","release_globs","max_tracked_branches"))
_UUID=re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_URL=re.compile(r"((https|ssh)://[^\s/@]+(@[^\s/]+)?(:[0-9]{1,5})?/\S*|[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:\S+)")
_BRANCH=re.compile(r"[A-Za-z0-9._/-]{1,255}")
_QUIET=re.compile(r"([01][0-9]|2[0-3]):[0-5][0-9]-([01][0-9]|2[0-3]):[0-5][0-9]")
_CREDENTIAL=re.compile(r"forge/[a-z0-9][a-z0-9._-]{0,62}")
# CQ2's closed positive allowlist of release globs (design v2 section 3.1), and the shapes it never admits.
_RELEASE_GLOBS=(re.compile(r"(release|releases|rel|hotfix)(/[A-Za-z0-9][A-Za-z0-9._-]{0,63})?/\*"),
                re.compile(r"v[0-9]+(\.[0-9xX]+)?/\*"), re.compile(r"prod|production|staging"))
_RELEASE_GLOB_REFUSED=re.compile(r"\.\.|//|\.lock|\.$|/\.")

def _repository_text(value):
    return isinstance(value,str) and 0<len(value)<=256

def _repository_policy(r):
    """The optional RM-1b fields, each only when present."""
    for key in ("owner_principal_id","project_id","registrant"):
        if key in r and not (isinstance(r[key],str) and _UUID.fullmatch(r[key])):raise ValueError("repositories_malformed")
    if "branch_mode" in r and r["branch_mode"] not in ("auto","pinned"):raise ValueError("repositories_malformed")
    if "extra_branches" in r:
        value=r["extra_branches"]
        if not isinstance(value,list) or len(value)>10 or len(set(map(repr,value)))!=len(value):raise ValueError("repositories_malformed")
        if not all(isinstance(b,str) and _BRANCH.fullmatch(b) and ".." not in b for b in value):raise ValueError("repositories_malformed")
    if "release_globs" in r:
        value=r["release_globs"]
        if not isinstance(value,list) or len(value)>5 or len(set(map(repr,value)))!=len(value):raise ValueError("repositories_malformed")
        for glob in value:
            if not isinstance(glob,str) or _RELEASE_GLOB_REFUSED.search(glob) or not any(p.fullmatch(glob) for p in _RELEASE_GLOBS):
                raise ValueError("repositories_malformed")
    if "max_tracked_branches" in r:
        value=r["max_tracked_branches"]
        if type(value) is not int or not 1<=value<=10:raise ValueError("repositories_malformed")

def verify_repositories(value,accounts,groups):
    """Strict shape of `repositories` -> {repository id: record}; any violation raises ValueError.

    A list of at most REPOSITORY_LIMIT records with distinct ids. Each record holds exactly the contract's ten fields
    (plus any of the optional RM-1b fields): a lower-case UUID id, a label of 1..256 characters, the active and enabled
    flags, a git url, an optional branch, interval_hours 1..168, an optional quiet window, an optional forge/ credential
    name, and 1..n read grants, each on an account (user) or group of the same snapshot, subject_type:subject_id unique
    within the record. All records' grants together at most REPOSITORY_GRANT_CAP."""
    if not isinstance(value,list) or len(value)>REPOSITORY_LIMIT:raise ValueError("repositories_malformed")
    out={};grants=0
    for r in value:
        if not isinstance(r,dict) or not REPOSITORY_REQUIRED<=set(r) or not set(r)<=REPOSITORY_REQUIRED|REPOSITORY_OPTIONAL:raise ValueError("repositories_malformed")
        if not isinstance(r["id"],str) or not _UUID.fullmatch(r["id"]) or r["id"] in out:raise ValueError("repositories_malformed")
        if not _repository_text(r["label"]) or type(r["active"]) is not bool or type(r["enabled"]) is not bool:raise ValueError("repositories_malformed")
        if not isinstance(r["url"],str) or not 0<len(r["url"])<=2000 or not _URL.fullmatch(r["url"]):raise ValueError("repositories_malformed")
        if r["branch"] is not None and not (isinstance(r["branch"],str) and _BRANCH.fullmatch(r["branch"])):raise ValueError("repositories_malformed")
        if type(r["interval_hours"]) is not int or not 1<=r["interval_hours"]<=168:raise ValueError("repositories_malformed")
        if r["quiet_window"] is not None and not (isinstance(r["quiet_window"],str) and _QUIET.fullmatch(r["quiet_window"])):raise ValueError("repositories_malformed")
        if r["credential_ref"] is not None and not (isinstance(r["credential_ref"],str) and _CREDENTIAL.fullmatch(r["credential_ref"])):raise ValueError("repositories_malformed")
        _repository_policy(r)
        if not isinstance(r["grants"],list) or not r["grants"]:raise ValueError("repositories_malformed")
        subjects=set()
        for g in r["grants"]:
            if not isinstance(g,dict) or set(g)!={"subject_type","subject_id","operation","consent_ref"}:raise ValueError("repositories_malformed")
            if g["subject_type"] not in ("user","group") or g["operation"]!="read" or not _repository_text(g["consent_ref"]):raise ValueError("repositories_malformed")
            if not isinstance(g["subject_id"],str) or not _UUID.fullmatch(g["subject_id"]):raise ValueError("repositories_malformed")
            if g["subject_id"] not in (accounts if g["subject_type"]=="user" else groups):raise ValueError("repositories_malformed")
            if (g["subject_type"],g["subject_id"]) in subjects:raise ValueError("repositories_malformed")
            subjects.add((g["subject_type"],g["subject_id"]))
        grants+=len(r["grants"])
        out[r["id"]]=r
    if grants>REPOSITORY_GRANT_CAP:raise ValueError("repositories_malformed")
    return out

FORGE_HOST_REQUIRED = frozenset(("host", "port", "schemes", "ssh_host_key", "allow_private_address", "require_credential"))
FORGE_HOST_OPTIONAL = frozenset(("id", "provider_type", "api_base_url"))
FORGE_CREDENTIAL_REQUIRED = frozenset(("name", "host", "port", "allowed_url_prefixes", "audience_ceiling_groups", "audience_ceiling_projects"))
FORGE_CREDENTIAL_OPTIONAL = frozenset(("credential_scope", "provider_type", "org_name", "usable_by"))
FORGE_PROVIDER_TYPES = frozenset(("gitea", "forgejo", "github", "gitlab", "git"))
FORGE_CREDENTIAL_SCOPES = frozenset(("repo", "org"))
_FORGE_HOST = re.compile(r"[^\s*?/#]+")
_FORGE_PREFIX = re.compile(r"(https|ssh)://\S+|[^\s:@]+@[^\s:]+:\S*")


def _forge_host_valid(value):
    return isinstance(value, str) and 0 < len(value) <= 255 and _FORGE_HOST.fullmatch(value) is not None


def _forge_port_valid(value):
    return value is None or (type(value) is int and 1 <= value <= 65535)


def verify_forge_hosts(value):
    """Strict shape validation of optional top-level `forge_hosts` list; any violation fails the whole snapshot."""
    if not isinstance(value, list) or len(value) > REPOSITORY_LIMIT:
        raise ValueError("forge_hosts_malformed")
    seen = set()
    out = []
    for item in value:
        if not isinstance(item, dict) or not FORGE_HOST_REQUIRED <= set(item) or not set(item) <= FORGE_HOST_REQUIRED | FORGE_HOST_OPTIONAL:
            raise ValueError("forge_hosts_malformed")
        if not _forge_host_valid(item["host"]) or not _forge_port_valid(item["port"]):
            raise ValueError("forge_hosts_malformed")
        key = (item["host"].strip().lower(), item["port"])
        if key in seen:
            raise ValueError("forge_hosts_malformed")
        seen.add(key)
        schemes = item["schemes"]
        if not isinstance(schemes, list) or not schemes or any(not isinstance(s, str) or s not in ("https", "ssh") for s in schemes):
            raise ValueError("forge_hosts_malformed")
        if len(set(schemes)) != len(schemes):
            raise ValueError("forge_hosts_malformed")
        ssh_key = item["ssh_host_key"]
        if ssh_key is not None and (not isinstance(ssh_key, str) or not 0 < len(ssh_key) <= 512 or any(ord(ch) < 32 or ord(ch) == 127 for ch in ssh_key)):
            raise ValueError("forge_hosts_malformed")
        if type(item["allow_private_address"]) is not bool or type(item["require_credential"]) is not bool:
            raise ValueError("forge_hosts_malformed")
        if "id" in item and not _repository_text(item["id"]):
            raise ValueError("forge_hosts_malformed")
        if "provider_type" in item and item["provider_type"] not in FORGE_PROVIDER_TYPES:
            raise ValueError("forge_hosts_malformed")
        if "api_base_url" in item:
            api_url = item["api_base_url"]
            if api_url is not None and (not isinstance(api_url, str) or not 0 < len(api_url) <= 512 or any(ch.isspace() for ch in api_url) or not (api_url.startswith("https://") or api_url.startswith("http://"))):
                raise ValueError("forge_hosts_malformed")
        out.append(item)
    return out


def verify_forge_credentials(value):
    """Strict shape validation of optional top-level `forge_credentials` list; any violation fails the whole snapshot."""
    if not isinstance(value, list) or len(value) > REPOSITORY_LIMIT:
        raise ValueError("forge_credentials_malformed")
    seen = set()
    out = []
    for item in value:
        if not isinstance(item, dict) or not FORGE_CREDENTIAL_REQUIRED <= set(item) or not set(item) <= FORGE_CREDENTIAL_REQUIRED | FORGE_CREDENTIAL_OPTIONAL:
            raise ValueError("forge_credentials_malformed")
        name = item["name"]
        if not isinstance(name, str) or _CREDENTIAL.fullmatch(name) is None or name in seen:
            raise ValueError("forge_credentials_malformed")
        seen.add(name)
        if not _forge_host_valid(item["host"]) or not _forge_port_valid(item["port"]):
            raise ValueError("forge_credentials_malformed")
        prefixes = item["allowed_url_prefixes"]
        if not isinstance(prefixes, list) or any(not isinstance(p, str) or not 0 < len(p) <= 2000 or _FORGE_PREFIX.fullmatch(p) is None for p in prefixes):
            raise ValueError("forge_credentials_malformed")
        for uuid_list_key in ("audience_ceiling_groups", "audience_ceiling_projects"):
            vals = item[uuid_list_key]
            if not isinstance(vals, list) or any(not isinstance(v, str) or _UUID.fullmatch(v) is None for v in vals):
                raise ValueError("forge_credentials_malformed")
        if "usable_by" in item:
            vals = item["usable_by"]
            if not isinstance(vals, list) or any(not isinstance(v, str) or _UUID.fullmatch(v) is None for v in vals):
                raise ValueError("forge_credentials_malformed")
        if "credential_scope" in item and item["credential_scope"] not in FORGE_CREDENTIAL_SCOPES:
            raise ValueError("forge_credentials_malformed")
        if "provider_type" in item and item["provider_type"] not in FORGE_PROVIDER_TYPES:
            raise ValueError("forge_credentials_malformed")
        if "org_name" in item and item["org_name"] is not None and not _repository_text(item["org_name"]):
            raise ValueError("forge_credentials_malformed")
        out.append(item)
    return out


def _repo_url_host_port(url):
    from urllib.parse import urlparse
    if "://" in url:
        parsed = urlparse(url)
        return (parsed.hostname or "").strip().lower(), parsed.port
    at_part = url.split("@", 1)[-1]
    host = at_part.split(":", 1)[0].strip().lower()
    return host, None


def build_codemap_snapshot_slice(payload, deployment_id, compartment_ids_by_repo, *, generation=None):
    """Validate forge_hosts/forge_credentials strictly and build the CodeMap snapshot slice."""
    if "forge_hosts" in payload:
        verify_forge_hosts(payload["forge_hosts"])
    if "forge_credentials" in payload:
        verify_forge_credentials(payload["forge_credentials"])
    gen = payload["generation"] if generation is None else int(generation)
    host_provider_by_key = {}
    host_provider_by_host = {}
    forge_hosts = []
    for h in payload.get("forge_hosts") or ():
        host_key = h["host"].strip().lower()
        port = h["port"]
        provider = h.get("provider_type") or "git"
        host_provider_by_key[(host_key, port)] = provider
        host_provider_by_host.setdefault(host_key, provider)
        entry = {
            "id": h.get("id") or (f"{host_key}:{port}" if port is not None else host_key),
            "host": host_key,
            "port": port,
            "schemes": [s.lower() for s in h["schemes"]],
            "ssh_host_key": h["ssh_host_key"],
            "allow_private_address": bool(h["allow_private_address"]),
            "require_credential": bool(h["require_credential"]),
            "provider_type": provider,
            "api_base_url": h.get("api_base_url"),
        }
        forge_hosts.append(entry)

    forge_credentials = []
    for c in payload.get("forge_credentials") or ():
        forge_credentials.append({
            "name": c["name"],
            "host": c["host"].strip().lower(),
            "port": c["port"],
            "allowed_url_prefixes": list(c["allowed_url_prefixes"]),
            "credential_scope": c.get("credential_scope", "repo"),
            "provider_type": c.get("provider_type", "git"),
            "org_name": c.get("org_name"),
            "usable_by": list(c.get("usable_by") or ()),
            "audience_ceiling_groups": list(c["audience_ceiling_groups"]),
            "audience_ceiling_projects": list(c["audience_ceiling_projects"]),
        })

    repos = []
    for r in payload.get("repositories") or ():
        repo_id = r["id"]
        comp_id = compartment_ids_by_repo.get(repo_id)
        if not comp_id:
            raise ValueError(f"missing repository compartment_id for {repo_id}")
        r_host, r_port = _repo_url_host_port(r["url"])
        provider = host_provider_by_key.get((r_host, r_port)) or host_provider_by_host.get(r_host) or "git"
        group_ids = [g["subject_id"] for g in r["grants"] if g.get("subject_type") == "group"]
        entry = {
            "id": repo_id,
            "compartment_id": comp_id,
            "label": r["label"],
            "display_name": r["label"],
            "active": bool(r["active"]),
            "enabled": bool(r["enabled"]),
            "state": "active" if r["active"] else "disabled",
            "url": r["url"],
            "provider_type": provider,
            "credential_ref": r["credential_ref"],
            "branch_mode": r.get("branch_mode", "auto"),
            "branch": r["branch"],
            "extra_branches": list(r.get("extra_branches") or ()),
            "release_globs": list(r.get("release_globs") or ()),
            "max_tracked_branches": int(r.get("max_tracked_branches", 3)),
            "interval_hours": int(r["interval_hours"]),
            "quiet_window": r["quiet_window"],
            "grants": [dict(g) for g in r["grants"]],
            "group_ids": group_ids,
        }
        for opt in ("owner_principal_id", "project_id", "registrant"):
            if opt in r:
                entry[opt] = r[opt]
        repos.append(entry)

    return {
        "deployment_id": str(deployment_id),
        "generation": gen,
        "forge_hosts": forge_hosts,
        "forge_credentials": forge_credentials,
        "repositories": repos,
    }

def strict_json(raw):
    def pairs(items):
        out={}
        for key,value in items:
            if key in out:raise ValueError("duplicate key")
            out[key]=value
        return out
    return json.loads(raw,object_pairs_hook=pairs)

def verify_snapshot(raw, keys, issuer, audience, config_version):
    """Shared pure verifier; caller retains denial/audit and transaction ownership."""
    if not isinstance(raw,bytes) or len(raw)>12*1024*1024:raise ValueError()
    parts=raw.strip().split(b".")
    if len(parts)!=3:raise ValueError()
    h=strict_json(base64.urlsafe_b64decode(parts[0]+b"="*(-len(parts[0])%4)))
    decoded=base64.urlsafe_b64decode(parts[1]+b"="*(-len(parts[1])%4))
    if len(decoded)>8*1024*1024:raise ValueError()
    a=strict_json(decoded)
    if h.get("alg")!="EdDSA" or h.get("typ")!="rb-lifecycle-snapshot+jwt" or h.get("kid") not in keys:raise ValueError()
    jwt.decode(raw.strip(),keys[h["kid"]],algorithms=["EdDSA"],issuer=issuer,audience=audience,leeway=10,options={"require":["iss","aud","iat","exp"]})
    if type(a.get("schema_version")) is not int or a.get("schema_version") not in (1, 2) or a.get("complete") is not True or a.get("source_config_version")!=config_version:raise ValueError()
    if a["schema_version"]==1 and "group_spaces" in a:raise ValueError()
    if a["schema_version"]==2 and not isinstance(a.get("group_spaces"),list):raise ValueError()
    if any(type(a.get(k)) is not int for k in ("generation","iat","exp")) or not 1<=a["generation"]<=9007199254740991 or not 0<a["exp"]-a["iat"]<=60:raise ValueError()
    def text(x):return isinstance(x,str) and 0<len(x)<=256
    if not text(a.get("actor_ref")):raise ValueError()
    for name in ("accounts","groups","projects","personal_consents"):
        if not isinstance(a.get(name),list):raise ValueError()
    group_spaces_list=a.get("group_spaces",[])
    if len(a["accounts"])+len(a["groups"])+len(a["projects"])+len(group_spaces_list)>10000:raise ValueError()
    accounts={};groups={};projects={};group_spaces={};subjects=set();grp_claims=set();grant_count=len(a["personal_consents"])
    for r in a["accounts"]:
        if not isinstance(r,dict) or not all(text(r.get(k)) for k in ("id","assertion_sub","label")) or type(r.get("active"))is not bool or r["id"] in accounts or r["assertion_sub"] in subjects:raise ValueError()
        accounts[r["id"]]=r;subjects.add(r["assertion_sub"])
    for r in a["groups"]:
        if not isinstance(r,dict) or not all(text(r.get(k)) for k in ("id","assertion_grp")) or type(r.get("active"))is not bool or r["id"] in groups or r["assertion_grp"] in grp_claims:raise ValueError()
        groups[r["id"]]=r;grp_claims.add(r["assertion_grp"])
    for r in a["projects"]:
        if not isinstance(r,dict) or not all(text(r.get(k)) for k in ("id","label")) or type(r.get("active"))is not bool or r["id"] in projects or not isinstance(r.get("grants"),list):raise ValueError()
        projects[r["id"]]=r;grant_count+=len(r["grants"])
        for g in r["grants"]:
            if not isinstance(g,dict) or g.get("subject_type") not in ("user","group") or g.get("operation") not in ("read","write") or not text(g.get("consent_ref")) or g.get("subject_id") not in (accounts if g["subject_type"]=="user" else groups):raise ValueError()
    for r in group_spaces_list:
        if not isinstance(r,dict) or set(r)!={"id","label","active","grants"} or not all(text(r.get(k)) for k in ("id","label")) or type(r.get("active"))is not bool or r["id"] in group_spaces or not isinstance(r.get("grants"),list):raise ValueError()
        group_spaces[r["id"]]=r;grant_count+=len(r["grants"])
        for g in r["grants"]:
            if not isinstance(g,dict) or set(g)!={"subject_type","subject_id","operation","consent_ref"} or g.get("subject_type") not in ("user","group") or g.get("operation") not in ("read","write") or not text(g.get("consent_ref")) or g.get("subject_id") not in (accounts if g["subject_type"]=="user" else groups):raise ValueError()
    if grant_count>100000:raise ValueError()
    for r in a["personal_consents"]:
        if not isinstance(r,dict) or r.get("owner_id") not in accounts or r.get("reader_id") not in accounts or not text(r.get("consent_ref")):raise ValueError()
    # Optional element: absent = the snapshot says nothing about shared-area writers (the consumer's documented
    # fallback decides); present = it must be well formed, or the whole snapshot is refused.
    if "shared_writers" in a:verify_shared_writers(a["shared_writers"],accounts)
    # Optional element (CM-2a): absent = no repository is exported; present = it must be well formed, or the whole
    # snapshot is refused.
    if "repositories" in a:verify_repositories(a["repositories"],accounts,groups)
    digest=hashlib.sha256(raw.strip()).hexdigest()
    return a, digest

class Lifecycle:
    def __init__(self,control,keys,issuer,audience,config_version):
        self.control,self.keys,self.issuer,self.audience,self.config_version=control,keys,issuer,audience,config_version
        with control.connect() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS lifecycle(generation INTEGER,digest TEXT,iat INTEGER,expiry INTEGER,denied INTEGER);
            INSERT INTO lifecycle SELECT 0,'',0,0,1 WHERE NOT EXISTS(SELECT 1 FROM lifecycle);
            CREATE TABLE IF NOT EXISTS managed_compartments(id TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS managed_grants(compartment TEXT,type TEXT,subject TEXT,operation TEXT,PRIMARY KEY(compartment,type,subject,operation));
            CREATE TABLE IF NOT EXISTS group_bindings(id TEXT PRIMARY KEY,assertion_grp TEXT UNIQUE,active INTEGER);
            CREATE TABLE IF NOT EXISTS snapshot_elements(name TEXT PRIMARY KEY,generation INTEGER);
            CREATE TABLE IF NOT EXISTS shared_writers(scope TEXT,account TEXT,PRIMARY KEY(scope,account));
            INSERT OR REPLACE INTO state VALUES('lifecycle_enabled',1);
            """)
    def reject(self):
        with self.control.connect() as c:
            c.execute("UPDATE lifecycle SET denied=1")
            self.control.event(c,{"kind":"control","schema_version":1,"action":"snapshot-deny"})
    def apply_file(self,path):
        try:
            with open(path,"rb") as f:raw=f.read(12*1024*1024+1)
            return self.apply(raw)
        except Exception:
            self.reject()
            return False
    def apply(self,raw):
        try:
            a,digest=verify_snapshot(raw,self.keys,self.issuer,self.audience,self.config_version)
            accounts={r["id"]:r for r in a["accounts"]}
            groups={r["id"]:r for r in a["groups"]}
            projects={r["id"]:r for r in a["projects"]}
            group_spaces={r["id"]:r for r in a.get("group_spaces",[])}
            with self.control.connect() as c:
                c.execute("BEGIN IMMEDIATE")
                old=c.execute("SELECT generation,digest,iat FROM lifecycle").fetchone()
                if a["generation"]<old[0] or a["iat"]<old[2]-10:raise ValueError()
                if a["generation"]==old[0]:
                    if digest!=old[1]:raise ValueError()
                    c.execute("UPDATE lifecycle SET denied=0")
                    return True
                version=c.execute("SELECT value FROM state WHERE key='version'").fetchone()[0]
                for r in accounts.values():
                    previous=c.execute("SELECT subject FROM principals WHERE principal=?",(r["id"],)).fetchone()
                    if previous and previous[0]!=r["assertion_sub"]:raise ValueError("mapping migration required")
                    previous=c.execute("SELECT principal FROM principals WHERE subject=?",(r["assertion_sub"],)).fetchone()
                    if previous and previous[0]!=r["id"]:raise ValueError("mapping collision")
                for r in groups.values():
                    previous=c.execute("SELECT assertion_grp FROM group_bindings WHERE id=?",(r["id"],)).fetchone()
                    if previous and previous[0]!=r["assertion_grp"]:raise ValueError("group mapping migration required")
                c.execute("UPDATE principals SET active=0")
                c.execute("UPDATE group_bindings SET active=0")
                c.execute("UPDATE compartments SET state='disabled' WHERE id IN (SELECT id FROM managed_compartments)")
                c.execute("DELETE FROM grants WHERE EXISTS(SELECT 1 FROM managed_grants m WHERE m.compartment=grants.compartment AND m.type=grants.type AND m.subject=grants.subject AND m.operation=grants.operation)")
                c.execute("DELETE FROM managed_grants")
                # 549cc51f (F4): the shared-writer rows belong to ONE applied generation, reset like managed_grants.
                c.execute("DELETE FROM shared_writers")
                c.execute("DELETE FROM snapshot_elements")
                import uuid
                def ensure(kind,ident,label,active):
                    found=c.execute("SELECT id FROM compartments WHERE deployment=? AND kind=? AND stable_id=?",(self.issuer,kind,ident)).fetchone()
                    cid=found[0] if found else str(uuid.uuid4())
                    c.execute("INSERT OR IGNORE INTO compartments VALUES(?,?,?,?,?,'pending')",(cid,self.issuer,kind,ident,label))
                    c.execute("UPDATE compartments SET label=?,state=? WHERE id=?",(label,"active" if active else "disabled",cid))
                    c.execute("INSERT OR IGNORE INTO managed_compartments VALUES(?)",(cid,))
                    return cid
                def grant(cid,typ,subject,op,consent):
                    # Existing local tuple collision is retained; lifecycle ownership is explicit.
                    existed=c.execute("SELECT 1 FROM grants WHERE compartment=? AND type=? AND subject=? AND operation=?",(cid,typ,subject,op)).fetchone()
                    if not existed:
                        c.execute("INSERT INTO grants VALUES(?,?,?,?,?)",(cid,typ,subject,op,consent))
                        c.execute("INSERT INTO managed_grants VALUES(?,?,?,?)",(cid,typ,subject,op))
                personal={}
                for ident,r in accounts.items():
                    c.execute("INSERT INTO principals VALUES(?,?,?,?) ON CONFLICT(subject) DO UPDATE SET version=excluded.version,active=excluded.active",(r["assertion_sub"],ident,version,int(r["active"])))
                    cid=ensure("personal",ident,r["label"],r["active"]);personal[ident]=cid
                    for op in ("read","write"):grant(cid,"user",ident,op,"owner")
                for ident,r in groups.items():c.execute("INSERT INTO group_bindings VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET assertion_grp=excluded.assertion_grp,active=excluded.active",(ident,r["assertion_grp"],int(r["active"])))
                for ident,r in projects.items():
                    cid=ensure("project",ident,r["label"],r["active"])
                    for g in r["grants"]:grant(cid,g["subject_type"],g["subject_id"],g["operation"],g["consent_ref"])
                for ident,r in group_spaces.items():
                    cid=ensure("group",ident,r["label"],r["active"])
                    for g in r["grants"]:grant(cid,g["subject_type"],g["subject_id"],g["operation"],g["consent_ref"])
                for r in a["personal_consents"]:grant(personal[r["owner_id"]],"user",r["reader_id"],"read",r["consent_ref"])
                if "shared_writers" in a:
                    # The marker records that THIS generation carries the element (an empty list included);
                    # Control.write_scope honours the rows only while the marker's generation is the applied one.
                    c.execute("INSERT INTO snapshot_elements VALUES('shared_writers',?)",(a["generation"],))
                    for item in a["shared_writers"]:
                        for ident in item["accounts"]:c.execute("INSERT INTO shared_writers VALUES(?,?)",(item["scope"],ident))
                c.execute("UPDATE lifecycle SET generation=?,digest=?,iat=?,expiry=?,denied=0",(a["generation"],digest,a["iat"],a["exp"]))
                self.control.event(c,{"kind":"control","schema_version":1,"action":"snapshot","generation":a["generation"],"digest":digest,"actor":a["actor_ref"]})
            return True
        except Exception:
            self.reject()
            return False
