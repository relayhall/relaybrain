"""Offline validator for the DEV PostgreSQL candidate manifest (deployment/dev-pg).

Never connects, never reads a real secret, never talks to Docker. It checks the
SHIPPED template files (or an instantiated copy of them): the compose file
parses and is hardened, the image is pinned to an immutable identity, no port
is published, secrets are host files (never values), the connection budget
fits PostgreSQL's max_connections, both configuration examples load through
the reviewed deployment_config loaders (with throw-away placeholder files in a
temporary directory), the API listen port is an explicit non-privileged value
that the gateway route's upstream port equals, both host unit templates keep
their hardening, carry no capability and declare an EMPTY bounding set rather
than leaving it absent, the PostgreSQL service declares
the same uid AND gid those units run as and mounts its data directory from the
estate (with `--estate`, the mounted user database is checked line by line),
no private identifier is present unless explicitly allowed,
and candidate-manifest.json matches the files byte for byte.

    python3 scripts/validate_dev_pg_candidate.py [--strict] [--allow-file F] [--estate E --source-config S] [--write-manifest] [DIR]

`--source-config S` names the deployment config the EXISTING source runs with (the kf source's
`relaybrain-source --config` file); only its `categories` is read, and the PG API config's `categories` must
equal it exactly (S5: the PG source serves the existing source config's category list). It is required with
`--estate`, so no instantiated estate passes with a category list of its own.

`--estate E` additionally checks the instantiated estate's interpreter (D7):
E/venv/pyvenv.cfg home= and every E/venv/bin/python* resolve inside E, and
E/python carries a SHA256SUMS manifest -- ProtectHome=yes hides anything under
/home, so a per-user toolchain fails at ExecStart. It also checks the mounted
user database E/postgres/passwd line by line (D9), which compares one entry
against the compose identity -- so `--estate` with a still-templated compose
file is REFUSED rather than silently half-checked (r10 NOTE-1): it belongs with
the instantiated files, where both sides are numeric.

--strict refuses every `${...}` placeholder left in the compose file and any
profile service: it FAILS on the shipped template by design and is the mode
for the instantiated estate files. Instantiated files carry real identifiers
(issuer host, audience UUID, key ids, the exporter's snapshot path, the helper
sha256, container/network ids, the upstream bind address) that check_private
and check_gateway refuse unconditionally; `--allow-file F` names a JSON file
`{"identifiers": [...]}` listing the EXACT identifiers the files may carry.
Entries are literal strings (no wildcard or pattern characters, no whitespace,
no duplicates); every matched identifier must be listed, anything not listed
still fails, and the allow-file's sha256 is printed on PASS so the lane report
can bind the run to it. What no offline check can see: the first boot of the
official postgres image (initdb, a temporary server started with the compose
command arguments, POSTGRES_DB created over the Unix socket) -- that is gate
G-boot in docs/dev-pg-candidate.md, proven only in a disposable project.
--write-manifest rewrites candidate-manifest.json from the current file bytes
(the freeze step). PASS means "offline shape only"; deployment stays
PREPARED, NOT EXECUTED.
"""
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DIR = ROOT / "deployment" / "dev-pg"
COMPOSE = "compose.dev-pg.yml"
API_EXAMPLE = "config.dev-pg.api.example.json"
LIFECYCLE_EXAMPLE = "config.dev-pg.lifecycle.example.json"
PG_CONF = "postgresql.dev-pg.conf"
PG_HBA = "pg_hba.dev-pg.conf"
GATEWAY = "gateway-route.dev-pg.conf"
UNIT = "relaybrain-pg-source.service"
UNIT_LIFECYCLE = "relaybrain-pg-lifecycle.service"
MANIFEST = "candidate-manifest.json"
DOC = "docs/dev-pg-candidate.md"
SHIPPED = (COMPOSE, API_EXAMPLE, LIFECYCLE_EXAMPLE, PG_CONF, PG_HBA, GATEWAY, UNIT, UNIT_LIFECYCLE)
# Files outside DIR that the manifest freezes together with the template.
COMPANIONS = ("scripts/validate_dev_pg_candidate.py", "tests/test_dev_pg_candidate.py", DOC)

PLACEHOLDER = r"\$\{[A-Z][A-Z0-9_]*:\?[^}]*\}"
PLACEHOLDER_ANY = re.compile(r"\$\{[^}]*\}")
# Two immutable image forms, distinguished explicitly (docs/dev-pg-candidate.md S1):
#   image-ID form      `sha256:<local image id>`   -- the pin the template uses (pull_policy never,
#                                                     the way the existing relaybrain-dev overlay pins);
#   digest-reference   `name@sha256:<repo digest>` -- registry provenance / pull fallback only.
# A tag next to a digest (`name:tag@sha256:...`) is refused: the tag is noise that hides a mismatch.
IMAGE_ID = re.compile(r"^sha256:(?P<digest>[0-9a-f]{64}|" + PLACEHOLDER + r")$")
DIGEST_REFERENCE = re.compile(r"^[a-z0-9][a-z0-9./_-]*@sha256:(?P<digest>[0-9a-f]{64})$")
TAG_AND_DIGEST = re.compile(r"^[a-z0-9][a-z0-9./_-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")
# The PostgreSQL server images this candidate knows (docs/dev-pg-candidate.md S1), each with the facts read from
# its own metadata: the local image id (the config digest, which a classic-store `docker image inspect` reports as
# Id), the repository (index) digest, the PostgreSQL server version and the pgvector it ships. Registered
# migration 0013_projections needs pgvector >= 0.8.0 (deployment/target-roles/provision-vector.sql), so an image
# without pgvector is refused for a store whose registered version is 13 or above (`store_version`).
KNOWN_IMAGES = (
    {"name": "postgres:16", "image_id": "80f4c7a5e91618546dce5b4fe60cf03b14c0f9efa7e40157278d122772ced8d2",
     "repo_digest": "f1c3376c26f2609ab9f29f71f824103fe2fcd8ee0346485cb6122a4f93df6f94",
     "postgres": "16.15", "package": "16.15-1.pgdg13+2", "pgvector": None},
    {"name": "pgvector/pgvector:0.8.7-pg16", "image_id": "f1447071e6c8449dcf4056aa0994c81d3566ce5ee232de36b04dc25696a116dd",
     "repo_digest": "7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a",
     "postgres": "16.15", "package": "16.15-1.pgdg12+2", "pgvector": "0.8.7"},
)
PGVECTOR_FROM_VERSION = 13
ALLOWED_IMAGE_IDS = frozenset(image["image_id"] for image in KNOWN_IMAGES)
ALLOWED_REPO_DIGESTS = frozenset(image["repo_digest"] for image in KNOWN_IMAGES)
ALLOWED_DIGESTS = ALLOWED_IMAGE_IDS | ALLOWED_REPO_DIGESTS
# The image the template pins (S1): the one image every known store version can run.
PINNED_IMAGE = KNOWN_IMAGES[1]
PLACEHOLDER_UUID = re.compile(r"^00000000-0000-4000-8000-00000000000[0-9]$")
# Private-identifier detectors. Each yields the exact TOKEN that an allow-file must list. They are CLASSES and
# name no deployment value (the tree's residue gate, scripts/verify_n8_publication_pack.py, adds the deployment
# set from outside the tree): any path under /srv other than the /srv/example placeholder, any domain name under a
# real top-level domain that is not a reserved placeholder (example.com/.org/.net and the .example, .test,
# .invalid, .localhost names), and a compose project's private environment file name.
HOSTNAME_TLDS = ("com", "net", "org", "eu", "uk", "io", "dev", "ai", "cloud", "tech", "online", "site", "xyz", "biz",
                 "de", "pl", "fr", "nl", "us", "lan", "home", "internal", "corp", "local", "arpa")
PLACEHOLDER_HOSTNAME = re.compile(r"(?i)(?:^|\.)example\.(?:com|org|net)$")
PRIVATE = (
    ("DEV estate path", re.compile(r"(?<![A-Za-z0-9_.-])(/srv/(?!example/)[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_./-]*)")),
    ("private address", re.compile(r"(?<![0-9.])(192\.168\.[0-9]{1,3}\.[0-9]{1,3})(?![0-9])")),
    # A name may follow "_" and be followed by "-" or "(" (the pre-class rule caught those contexts too); a "-" that
    # continues into a longer dotted token is a file name (compose.dev-pg.yml), not a host.
    ("private hostname", re.compile(r"(?i)(?<![A-Za-z0-9.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+(?:"
                                    + "|".join(HOSTNAME_TLDS) + r"))(?![A-Za-z0-9_]|\.[A-Za-z0-9]|-[A-Za-z0-9-]*\.[A-Za-z0-9])")),
    ("DEV key id", re.compile(r"\b(dev-(?:assertion|lifecycle)-[0-9]+)\b")),
    ("private environment file", re.compile(r"\b([a-z0-9]+(?:-[a-z0-9]+)+_private)\b")),
    ("UUID", re.compile(r"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b")),
    ("64-hex", re.compile(r"\b([0-9a-f]{64})\b")),
)
# Mount contract of the postgres service (S2, same-uid topology). Every path of this
# project lives in ONE estate directory: the parameter bind fixes that prefix and every
# other mount, plus the compose file secret, must sit at its documented place under it.
DATA_TARGET = "/var/lib/postgresql/data"
CONF_TARGET = "/etc/relaybrain-pg"
TLS_TARGET = "/run/relaybrain-pg-tls"
PASSWD_TARGET = "/etc/passwd"
# target -> (path under the estate, read_only). The data bind is the ONE writable mount:
# the official entrypoint chowns nothing when it is not root, so the directory is
# pre-created 0700 for the service uid and a named volume (created root-owned) is refused.
REQUIRED_MOUNTS = {
    DATA_TARGET: ("/pgdata", False),
    CONF_TARGET: ("/postgres/conf", True),
    TLS_TARGET: ("/postgres/tls", True),
    PASSWD_TARGET: ("/postgres/passwd", True),
}
SECRET_FILE_SUFFIX = "/secrets/pg_superuser.pw"
# One estate identity for the PostgreSQL server and both host units (D9): the compose
# service names the uid/gid placeholders, the units name the user/group placeholder of
# the SAME identity, and an instantiated estate carries the numeric ids on both sides.
SERVICE_UID_TOKEN = "RELAYBRAIN_DEV_PG_SERVICE_UID"
SERVICE_GID_TOKEN = "RELAYBRAIN_DEV_PG_SERVICE_GID"
SERVICE_USER_TOKEN = "RELAYBRAIN_DEV_PG_SERVICE_USER"
SERVICE_GROUP_TOKEN = "RELAYBRAIN_DEV_PG_SERVICE_GROUP"
# The ptrace access mode (man 2 ptrace, check step 3) denies the read unless the target's
# real, effective AND saved-set UIDs *and* GIDs all equal the caller's -- so User= and
# Group= are checked the same way, against the two halves of the compose `user:`.
IDENTITY_DIRECTIVES = (("User", SERVICE_USER_TOKEN, SERVICE_UID_TOKEN, "uid"),
                       ("Group", SERVICE_GROUP_TOKEN, SERVICE_GID_TOKEN, "gid"))
# <estate>/postgres/passwd: the one estate file whose expected content is fully known.
PASSWD_RELATIVE = "postgres/passwd"
IMAGE_POSTGRES_ID = "999"
NOLOGIN_SHELLS = frozenset(("/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false"))
# The NAME field is the field check_estate_passwd classifies on, so it is constrained like
# every other field (r10 MINOR-1): the portable user-name shape, no padding, never empty --
# ` root` is not `root`, and an unconstrained name would be taken for the service entry.
PASSWD_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,31}$")
INTERPOLATED_TOKEN = re.compile(r"^\$\{([A-Z][A-Z0-9_]*)(?::[?+-][^}]*)?\}$")
BARE_TOKEN = re.compile(r"^[A-Z][A-Z0-9_]{3,}$")
NUMERIC_ID = re.compile(r"^[0-9]{1,10}$")
# Service keys this project never declares. cap_add and userns_mode carry their reason:
# both silently break the clock path, which is why they are refused rather than reviewed.
REFUSED_SERVICE_KEYS = {
    "network_mode": "", "pid": "", "ipc": "", "devices": "", "extra_hosts": "",
    "cap_add": " -- it also breaks the clock path: commoncap grants a ptrace-mode read only when the "
               "CALLER's capabilities are a superset of the target's PERMITTED set, and both host units "
               "hold none, so any capability added here makes /proc/<pid>/ns/time unreadable (D9)",
    "privileged": " -- see cap_add: it would also break the clock path (D9)",
    "userns_mode": " -- it would remap the container to a different host uid and void the same-uid topology (D9)",
}
SECRET_NAME = re.compile(r"(?i)(password|passwd|secret|token|private_key|sslkey)")
SECRET_ENV_FILE = re.compile(r"^/run/secrets/[A-Za-z0-9_.-]+$")
GATEWAY_UPSTREAM = re.compile(r"proxy_pass\s+http://([^/:\s]+):([0-9]+)/")
BIND_ADDR_TOKEN = "RELAYBRAIN_DEV_PG_SOURCE_BIND_ADDR"
MIN_PORT = 1024
ALLOW_FORBIDDEN = re.compile(r"[\s*?\[\]()|\\^$+{}]")


class AllowFileRefused(ValueError):
    """The allow-file is not an exact, literal identifier list."""


def sorted_repo_digest():
    """The repository digest of the pinned image (one value; a helper for tests and the doc)."""
    return PINNED_IMAGE["repo_digest"]


def store_version():
    """The highest registered migration of this tree: the version a store built from it reaches."""
    from relaybrain.foundation.postgres import migrations
    return max(migrations.REGISTRY)


def _image_fault(field, digest, version, form):
    """None when the image is known and can run a store at `version`; else the refusal text."""
    image = next((i for i in KNOWN_IMAGES if i[field] == digest), None)
    if image is None:
        return form + ": " + digest[:12] + " is not a known PostgreSQL 16 image (S1)"
    if image["pgvector"] is None and version >= PGVECTOR_FROM_VERSION:
        return (form + ": " + digest[:12] + " is " + image["name"] + " (PostgreSQL " + image["postgres"]
                + ") without pgvector; a store at registered version %d needs pgvector >= 0.8.0 from "
                "0013_projections on, so the image must be " % version + PINNED_IMAGE["name"] + " (S1)")
    return None


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_allow_file(path):
    """Exact identifiers only: literal strings, no pattern characters, no duplicates."""
    raw = Path(path).read_bytes()
    if len(raw) > 65536:
        raise AllowFileRefused("allow-file oversized")
    try:
        document = json.loads(raw)
    except ValueError:
        raise AllowFileRefused("allow-file is not JSON") from None
    if not isinstance(document, dict) or set(document) != {"identifiers"} or not isinstance(document["identifiers"], list):
        raise AllowFileRefused("allow-file must be {\"identifiers\": [...]}")
    identifiers = []
    for item in document["identifiers"]:
        if not isinstance(item, str) or not 1 <= len(item) <= 256:
            raise AllowFileRefused("allow-file entry must be a string of 1..256 characters")
        if ALLOW_FORBIDDEN.search(item):
            raise AllowFileRefused("allow-file entry carries a wildcard/pattern/whitespace character: " + item)
        if item in identifiers:
            raise AllowFileRefused("allow-file duplicate entry: " + item)
        identifiers.append(item)
    return frozenset(identifiers), hashlib.sha256(raw).hexdigest()


def _strings(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, str):
        yield value


def _parse_conf(text):
    """key -> LAST value: systemd (and PostgreSQL) apply the last assignment of a directive.

    Exact for the scalar directives checked by value here. For systemd's LIST directives it is a
    decision procedure rather than a model of the value: two non-empty assignments are merged by
    OR (systemd.exec(5)'s own example -- `CAP_A CAP_B` then `CAP_B CAP_C` yields A, B *and* C), so
    the last value is not the effective one there. The only list directive this file checks by
    value is CapabilityBoundingSet, and the property that check actually needs -- LAST ASSIGNMENT
    EMPTY implies the effective set is empty -- is exactly what the specification grants; the
    reasoning and its limits are set out in check_unit.
    """
    values = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip("'")
    return values


def _split_outside_placeholder(value, separator=":"):
    """Split on `separator` at depth 0 only: `${VAR:?message}` carries colons of its own."""
    parts, buffer, depth, index = [], "", 0, 0
    while index < len(value):
        if value.startswith("${", index):
            depth += 1
            buffer += "${"
            index += 2
            continue
        character = value[index]
        index += 1
        if character == "}" and depth:
            depth -= 1
            buffer += character
        elif character == separator and not depth:
            parts.append(buffer)
            buffer = ""
        else:
            buffer += character
    parts.append(buffer)
    return parts


def _identity(value):
    """('token', NAME) for a placeholder or bare token, ('id', int) for a numeric id, else None."""
    value = (value or "").strip().strip('"')
    interpolated = INTERPOLATED_TOKEN.match(value)
    if interpolated:
        return ("token", interpolated.group(1))
    if BARE_TOKEN.match(value):
        return ("token", value)
    if NUMERIC_ID.match(value):
        return ("id", int(value))
    return None


def _shown(identity):
    return identity[1] if identity[0] == "token" else str(identity[1])


def check_compose(document, strict, version=None):
    version = store_version() if version is None else version
    errors = []
    if not isinstance(document, dict) or document.get("name") != "relaybrain-dev-pg":
        return ["compose: project name must be relaybrain-dev-pg"]
    services = document.get("services")
    if not isinstance(services, dict) or not services:
        return ["compose: services missing"]
    if set(services) != {"postgres"}:
        # D5: the project runs the PostgreSQL primary only; both entrypoints are host units.
        errors.append("compose: the project must run the postgres service only (found: " + ", ".join(sorted(services)) + ")")
    networks = document.get("networks") or {}
    for name, network in networks.items():
        if not isinstance(network, dict) or not (network.get("internal") is True or network.get("external") is True):
            errors.append("compose: network " + name + " must be internal or a declared external network")
    for name, secret in (document.get("secrets") or {}).items():
        if not isinstance(secret, dict) or set(secret) != {"file"} or not isinstance(secret["file"], str):
            errors.append("compose: secret " + name + " must reference a host file path only")
    for name, service in services.items():
        if not isinstance(service, dict):
            errors.append("compose: service " + name + " malformed")
            continue
        where = "compose: service " + name + " "
        if "profiles" in service and strict:
            errors.append(where + "is a profile service; blocked shapes are refused in strict mode")
        image = service.get("image")
        if not isinstance(image, str):
            errors.append(where + "image must be pinned (sha256:<image id> or name@sha256:<repo digest>)")
        elif TAG_AND_DIGEST.match(image):
            errors.append(where + "image carries a tag next to its digest; use the image-ID or digest-reference form only")
        elif IMAGE_ID.match(image):
            digest = IMAGE_ID.match(image).group("digest")
            if digest.startswith("${"):
                if strict:
                    errors.append(where + "image id is a placeholder: no built image is claimed")
            else:
                fault = _image_fault("image_id", digest, version, "image-ID form")
                if fault:
                    errors.append(where + fault)
        elif DIGEST_REFERENCE.match(image):
            digest = DIGEST_REFERENCE.match(image).group("digest")
            fault = _image_fault("repo_digest", digest, version, "digest-reference form")
            if fault:
                errors.append(where + fault)
        else:
            errors.append(where + "image must be pinned (sha256:<image id> or name@sha256:<repo digest>)")
        if "build" in service:
            errors.append(where + "must not build; the image is pinned by digest")
        if service.get("pull_policy") != "never":
            errors.append(where + "pull_policy must be never")
        if "ports" in service or "expose" in service:
            errors.append(where + "published port refused: only the existing gateway reaches this project")
        for key, reason in sorted(REFUSED_SERVICE_KEYS.items()):
            if key in service:
                errors.append(where + key + " refused" + reason)
        if service.get("read_only") is not True:
            errors.append(where + "read_only must be true")
        if service.get("cap_drop") != ["ALL"]:
            # Load-bearing for the CLOCK PATH as well as for the container (D9, r9 NOTE-1):
            # commoncap grants a ptrace-mode read only when the CALLER's capabilities are a
            # superset of the target's PERMITTED set, and both host units hold none. Any
            # capability left on this service therefore makes /proc/<pid>/ns/time unreadable
            # and the collector fails closed -- see REFUSED_SERVICE_KEYS["cap_add"].
            errors.append(where + "cap_drop must be [ALL]")
        if "no-new-privileges:true" not in (service.get("security_opt") or []):
            errors.append(where + "security_opt must include no-new-privileges:true")
        user = service.get("user")
        if not isinstance(user, str) or not user or _split_outside_placeholder(user)[0].strip() in ("0", "root"):
            errors.append(where + "must run as a non-root user")
        environment = service.get("environment") or {}
        if isinstance(environment, list):
            # List form (KEY=value or bare KEY): normalised, never trusted more than the map form.
            pairs = [str(item).split("=", 1) for item in environment]
            environment = {pair[0]: (pair[1] if len(pair) == 2 else "") for pair in pairs}
        if not isinstance(environment, dict):
            errors.append(where + "environment must be a map or a list")
            environment = {}
        for key, value in environment.items():
            if SECRET_NAME.search(str(key)) and not (str(key).endswith("_FILE") and SECRET_ENV_FILE.match(str(value))):
                errors.append(where + "inline secret value in environment: " + str(key))
        for volume in service.get("volumes") or []:
            if not isinstance(volume, dict):
                errors.append(where + "volume must use the long syntax")
                continue
            source = str(volume.get("source", ""))
            if "docker.sock" in source:
                errors.append(where + "Docker socket mount refused")
            if volume.get("type") == "volume":
                errors.append(where + "named volume refused: a non-root server cannot write a volume "
                              "created root-owned; the data directory is a pre-created bind mount (S3)")
            if volume.get("type") == "bind":
                if str(volume.get("target", "")) == DATA_TARGET:
                    # The one writable mount of this project (the server owns its data directory).
                    if volume.get("read_only") is True:
                        errors.append(where + "bind mount " + source + " is the data directory and must be writable")
                elif volume.get("read_only") is not True:
                    errors.append(where + "bind mount " + source + " must be read_only")
                if (volume.get("bind") or {}).get("create_host_path") is not False:
                    errors.append(where + "bind mount " + source + " must set create_host_path false")
        for network in service.get("networks") or []:
            if network not in networks:
                errors.append(where + "joins undeclared network " + str(network))
    if document.get("volumes"):
        errors.append("compose: top-level volumes refused: the data directory is a bind mount of "
                      "<estate>/pgdata, pre-created 0700 for the service uid (S3)")
    if strict:
        left = sorted({m.group(0) for value in _strings(document) for m in PLACEHOLDER_ANY.finditer(value)})
        for placeholder in left:
            errors.append("compose: placeholder left in strict mode: " + placeholder)
    return errors


def _compose_identity(service):
    """(uid, gid, errors) of the postgres service's `user:`; each id is an _identity() pair."""
    errors = []
    raw = service.get("user") if isinstance(service, dict) else None
    if not isinstance(raw, str) or not raw.strip():
        return None, None, ['compose: service postgres must declare user: "<service uid>:<service gid>" '
                            "-- the server runs as the host units' identity (S2)"]
    parts = [part.strip() for part in _split_outside_placeholder(raw.strip())]
    if len(parts) != 2 or not all(parts):
        return None, None, ['compose: service postgres user must be "<uid>:<gid>", both explicit (found ' + raw + ")"]
    found = {}
    for part, expected, label in ((parts[0], SERVICE_UID_TOKEN, "uid"), (parts[1], SERVICE_GID_TOKEN, "gid")):
        identity = _identity(part)
        if identity is None:
            errors.append("compose: service postgres " + label + " " + part + " is neither the "
                          + expected + " placeholder nor a numeric id")
        elif identity[0] == "token" and identity[1] != expected:
            errors.append("compose: service postgres " + label + " placeholder must be " + expected
                          + " (found " + identity[1] + ")")
        else:
            found[label] = identity
    if found.get("gid") == ("id", 0):
        errors.append("compose: service postgres gid 0 refused: the server must not join the root group")
    return found.get("uid"), found.get("gid"), errors


def check_estate_passwd(estate, document):
    """R9-MINOR-1: the mounted user database is the one estate file whose content is known.

    `<estate>/postgres/passwd` replaces the container's `/etc/passwd` so `initdb` can
    resolve the service uid (D9). Exactly three entries -- `root` 0:0, the image's own
    `postgres` 999:999 and the service identity, which must BE the compose identity --
    every name a portable user name, every password field the literal `x`, every shell a
    nologin, no second uid 0. Entries are classified by NAME, so the name is constrained
    first (r10 MINOR-1). The service entry can only be compared when the compose identity
    is numeric, so a still-templated compose file is refused here rather than skipped
    (r10 NOTE-1): `--estate` is for the instantiated files (S8 step 1).
    """
    path = Path(estate) / PASSWD_RELATIVE
    where = "estate: " + PASSWD_RELATIVE + " "
    if not path.is_file():
        return [where + "missing: the container's user database is a mounted estate file (D9)"]
    errors, entries = [], []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 7:
            errors.append(where + "is not a 7-field passwd entry: " + line.strip()[:60])
            continue
        entries.append(fields)
    if len(entries) != 3:
        errors.append(where + "must carry exactly 3 entries (root, postgres, the service identity); found %d"
                      % len(entries))
    names = [fields[0] for fields in entries]
    if len(set(names)) != len(names):
        errors.append(where + "carries a duplicate user name")
    for required in ("root", "postgres"):
        if names.count(required) != 1:
            errors.append(where + "must carry exactly one " + required + " entry")
    service_entries = [fields for fields in entries if fields[0] not in ("root", "postgres")]
    if len(service_entries) != 1:
        errors.append(where + "must carry exactly one entry for the service identity besides root and postgres")
    uid, gid, _ = _compose_identity(((document.get("services") or {}).get("postgres") or {})
                                    if isinstance(document, dict) else {})
    if uid is None or uid[0] != "id" or gid is None or gid[0] != "id":
        errors.append(where + "cannot be checked against the compose identity: the compose file under check "
                      "still carries the uid/gid placeholders -- --estate belongs with the INSTANTIATED files "
                      "(S8 step 1), where both sides are numeric")
    for fields in entries:
        name, password, entry_uid, entry_gid, shell = fields[0], fields[1], fields[2], fields[3], fields[6].strip()
        if not PASSWD_NAME.match(name):
            errors.append(where + "entry name " + repr(name) + " is not a portable user name (a letter or "
                          "underscore, then up to 31 letters, digits, underscores or hyphens); the name is "
                          "what this check classifies on, so a padded or empty one is refused")
        if password != "x":
            errors.append(where + "entry " + name + " must carry the literal password field x (found "
                          + password[:12] + ")")
        if shell not in NOLOGIN_SHELLS:
            errors.append(where + "entry " + name + " must have a nologin shell (found " + shell + ")")
        if name == "root":
            if (entry_uid, entry_gid) != ("0", "0"):
                errors.append(where + "the root entry must be 0:0")
        elif name == "postgres":
            if (entry_uid, entry_gid) != (IMAGE_POSTGRES_ID, IMAGE_POSTGRES_ID):
                errors.append(where + "the image's postgres entry must be " + IMAGE_POSTGRES_ID + ":"
                              + IMAGE_POSTGRES_ID)
        else:
            if "0" in (entry_uid, entry_gid):
                errors.append(where + "only root may carry uid or gid 0 (entry " + name + ")")
            for value, identity, label in ((entry_uid, uid, "uid"), (entry_gid, gid, "gid")):
                if identity is not None and identity[0] == "id" and value != str(identity[1]):
                    errors.append(where + "service entry " + label + " " + value + " is not the compose "
                                  + label + " " + str(identity[1]) + " (D9)")
    return errors


def check_identity(document, units, estate=None):
    """S2/D9, same-uid topology: PostgreSQL runs with the uid AND gid BOTH host units run with.

    That equality is the whole reason no capability is needed anywhere: the collector
    reads /proc/<postgres pid>/ns/time (clock_collector.py:219) as the OWNER of that
    process. The kernel's access-mode check compares the target's real, effective and
    saved-set UIDs *and* GIDs with the caller's, so `Group=` is checked exactly as
    `User=` is: a matching uid with a mismatched gid reproduces the very failure this
    topology removes (r9 review, MAJOR-1). It is checked in both states -- the shipped template pairs the uid/gid
    placeholders with the units' user placeholder, an instantiated estate carries the
    numeric ids on both sides -- and a half-instantiated pair fails. Bound claim: on the
    SHIPPED template this is a pairing of placeholders, which binds the estate to
    instantiate one identity but cannot prove a number; the load-bearing check is the
    numeric equality on the INSTANTIATED files, which is the mode the deployment
    procedure runs (--strict --allow-file --estate, S8 step 1). The mount contract
    travels with it: one estate prefix (fixed by the parameter bind), the data directory
    a writable bind under it, and no mount this project did not declare.
    """
    services = (document.get("services") or {}) if isinstance(document, dict) else {}
    service = services.get("postgres")
    if not isinstance(service, dict):
        return ["compose: service postgres missing; the same-uid topology cannot be checked"]
    uid, gid, errors = _compose_identity(service)
    expected_identity = {"User": uid, "Group": gid}
    for name in sorted(units):
        conf = _parse_conf(units[name])
        for directive, name_token, id_token, label in IDENTITY_DIRECTIVES:
            declared = (conf.get(directive) or "").strip()
            where = "unit " + name + ": " + directive + "="
            if not declared:
                errors.append(where + " is required: the ptrace access mode compares the caller's uid AND "
                              "gid with the target's (D9); a missing " + directive + " leaves the " + label
                              + " to the passwd database, which is not this identity")
                continue
            identity = _identity(declared)
            if identity == ("token", name_token):
                # The name placeholder and the id placeholder name ONE estate identity (S2).
                identity = ("token", id_token)
            elif identity is not None and identity[0] == "token":
                errors.append(where + declared + " is not the " + name_token
                              + " placeholder of the same-uid topology (S2)")
                continue
            elif identity is None:
                errors.append(where + declared + " cannot be compared with the compose " + label
                              + " offline; an instantiated unit carries the numeric service " + label + " (S2)")
                continue
            if identity == ("id", 0):
                errors.append(where + "0 refused: neither the server nor the units run as root or in the root group")
                continue
            if expected_identity[directive] is not None and identity != expected_identity[directive]:
                errors.append("same-uid topology broken: postgres runs with " + label + " "
                              + _shown(expected_identity[directive]) + " but unit " + name + " runs with "
                              + label + " " + _shown(identity) + " -- ptrace access needs the target's real, "
                              "effective and saved uid AND gid to match the caller's, and no capability is "
                              "left to substitute for it (D9)")
    mounts = {}
    for volume in service.get("volumes") or []:
        if isinstance(volume, dict):
            mounts[str(volume.get("target", ""))] = volume
    prefix = None
    conf_mount = mounts.get(CONF_TARGET)
    conf_source = str((conf_mount or {}).get("source", ""))
    conf_suffix = REQUIRED_MOUNTS[CONF_TARGET][0]
    if conf_source.endswith(conf_suffix):
        prefix = conf_source[:-len(conf_suffix)]
    else:
        errors.append("compose: the parameter bind at " + CONF_TARGET + " must come from <estate>"
                      + conf_suffix + "; it fixes the estate every other path of this project lives in")
    for target in sorted(REQUIRED_MOUNTS):
        suffix = REQUIRED_MOUNTS[target][0]
        volume = mounts.get(target)
        if volume is None:
            errors.append("compose: service postgres must bind-mount <estate>" + suffix + " at " + target + " (S2)")
            continue
        if volume.get("type") != "bind":
            errors.append("compose: the mount at " + target + " must be a bind of <estate>" + suffix
                          + " (found type " + str(volume.get("type")) + ")")
            continue
        source = str(volume.get("source", ""))
        if prefix is not None and source != prefix + suffix:
            errors.append("compose: the mount at " + target + " must be <estate>" + suffix + ", not " + source
                          + " -- every path of this project lives in one estate (S3)")
    for target in sorted(set(mounts) - set(REQUIRED_MOUNTS)):
        errors.append("compose: undeclared mount target " + target + " on service postgres")
    for name, secret in sorted((document.get("secrets") or {}).items()):
        path = str(secret.get("file", "")) if isinstance(secret, dict) else ""
        if prefix is not None and path != prefix + SECRET_FILE_SUFFIX:
            errors.append("compose: secret " + name + " must be the estate file <estate>" + SECRET_FILE_SUFFIX
                          + ", not " + path)
    if estate is not None and prefix is not None and "${" not in prefix:
        if os.path.normpath(prefix) != os.path.normpath(str(estate)):
            errors.append("compose: the instantiated estate prefix " + prefix + " is not the estate under check ("
                          + str(estate) + ")")
    return errors


def check_postgres(conf_text, hba_text, api_document):
    errors = []
    conf = _parse_conf(conf_text)
    try:
        max_connections = int(conf.get("max_connections", ""))
        reserved = int(conf.get("superuser_reserved_connections", "3"))
    except ValueError:
        return ["postgresql.conf: max_connections/superuser_reserved_connections must be integers"]
    from relaybrain.foundation.postgres.runtime_config import Resources
    resources = (api_document.get("resources") or {}) if isinstance(api_document, dict) else {}
    try:
        topology = Resources(replicas=resources.get("replicas", 1), database_budget=resources.get("database_budget", 32)).validate()
    except (ValueError, TypeError):
        return ["resources: reviewed topology refused by Resources.validate"]
    if topology.database_budget + reserved > max_connections:
        errors.append("resources: database_budget %d + superuser reserve %d exceeds max_connections %d"
                      % (topology.database_budget, reserved, max_connections))
    if topology.required > topology.database_budget:
        errors.append("resources: required connections exceed database_budget")
    expected = {"port": "5432", "ssl": "on", "password_encryption": "scram-sha-256", "hot_standby": "off",
                "default_transaction_read_only": "off", "log_statement": "none", "log_parameter_max_length": "0",
                "log_parameter_max_length_on_error": "0", "ssl_min_protocol_version": "TLSv1.2"}
    for key, value in expected.items():
        if conf.get(key) != value:
            errors.append("postgresql.conf: " + key + " must be " + value)
    for line in hba_text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if fields[-1] == "reject":
            continue
        # The one socket rule the first boot needs (the image entrypoint's local superuser login).
        if fields[:3] == ["local", "all", "relaybrain_superuser"] and fields[-1] == "scram-sha-256":
            continue
        if fields[0] != "hostssl" or fields[-1] != "scram-sha-256":
            errors.append("pg_hba.conf: every accepting rule must be hostssl + scram-sha-256 (or the local superuser scram rule): " + line)
    return errors


def _placeholder_files(document, root):
    """Replace every path-valued field with a throw-away file of the right kind."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    root = Path(root)
    counter = [0]

    def make(kind):
        counter[0] += 1
        path = root / ("placeholder-%d" % counter[0])
        if kind == "dir":
            path.mkdir()
            return str(path)
        if kind == "pem":
            path.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
            path.chmod(0o644)
        else:
            path.write_bytes(b"placeholder\n")
            path.chmod(0o600)
        return str(path)

    def walk(value, parent=None):
        if isinstance(value, dict):
            out = {}
            for key, item in value.items():
                if parent == "public_key_files":
                    out[key] = make("pem")
                elif key == "cas":
                    out[key] = make("dir")
                elif key in ("helper", "sslrootcert_file", "snapshot_file", "channel_secret_file") or key.endswith("password_file"):
                    out[key] = make("file")
                else:
                    out[key] = walk(item, key)
            return out
        if isinstance(value, list):
            return [walk(item, parent) for item in value]
        return value
    return walk(document)


def api_port(api_document):
    """The configured listen port (D6): the only place the port lives."""
    server = (api_document.get("server") or {}) if isinstance(api_document, dict) else {}
    port = server.get("port")
    return port if type(port) is int else None


def check_config_examples(api_document, lifecycle_document):
    errors = []
    from relaybrain.foundation.postgres import deployment_config as dc
    with tempfile.TemporaryDirectory() as tmp:
        for name, document, loader in ((API_EXAMPLE, api_document, dc.load_api_config),
                                       (LIFECYCLE_EXAMPLE, lifecycle_document, dc.load_lifecycle_config)):
            path = Path(tmp) / (name + ".instance")
            try:
                path.write_text(json.dumps(_placeholder_files(document, tmp)))
                loader(str(path))
            except dc.ConfigRefused as error:
                errors.append(name + ": refused by the reviewed loader: " + str(error))
            except Exception as error:  # a loader crash is a defect of the example, never a pass
                errors.append(name + ": loader failure " + type(error).__name__)
    if isinstance(api_document, dict):
        server = api_document.get("server") or {}
        if server.get("host") in ("0.0.0.0", "::", ""):
            errors.append(API_EXAMPLE + ": server.host must be a specific bind address, never a wildcard")
        port = api_port(api_document)
        if port is None:
            errors.append(API_EXAMPLE + ": server.port must be an explicit integer")
        elif not MIN_PORT <= port <= 65535:
            errors.append(API_EXAMPLE + ": server.port %d is privileged or out of range (allowed %d..65535)" % (port, MIN_PORT))
    return errors


def check_categories(api_document, source_config):
    """S5: the PG source serves the EXISTING source config's category list. `source_config` is the deployment config
    the existing (kf) source runs with (`relaybrain-source --config <file>`); only its `categories` is read, and the
    PG API config's `categories` must equal it exactly (the same entries in the same order: copied, not retyped)."""
    where = "categories (S5)"
    try:
        document = json.loads(Path(source_config).read_text())
    except (OSError, ValueError):
        return [where + ": the existing source config is unreadable or not JSON"]
    expected = document.get("categories") if isinstance(document, dict) else None
    if type(expected) is not list or not expected or any(type(c) is not str for c in expected):
        return [where + ": the existing source config carries no categories list"]
    served = api_document.get("categories") if isinstance(api_document, dict) else None
    if served == expected:
        return []
    served_list = served if isinstance(served, list) else []
    missing = [c for c in expected if c not in served_list]
    extra = [c for c in served_list if c not in expected]
    detail = "; ".join(part for part in (("missing " + ", ".join(missing)) if missing else "",
                                         ("not in the source config " + ", ".join(map(str, extra))) if extra else "",
                                         "same entries, other order or count" if not missing and not extra else "") if part)
    return [where + ": " + API_EXAMPLE + " categories " + json.dumps(served) + " are not the existing source config's "
            + json.dumps(expected) + " (" + detail + ")"]


def check_gateway(text, port, allowed=frozenset()):
    """One TLS server block, exact locations, upstream = the bind-address token (or an allowed
    literal address) on exactly the configured API port."""
    errors = []
    if not re.search(r"^\s*listen\s+\d+\s+ssl;", text, re.M):
        errors.append("gateway: the route must listen with ssl")
    if "location / { return 404; }" not in text:
        errors.append("gateway: unknown paths must return 404")
    upstreams = GATEWAY_UPSTREAM.findall(text)
    if not upstreams or len(upstreams) != len(re.findall(r"proxy_pass\s", text)):
        errors.append("gateway: every proxy_pass must be http://<upstream>:<port>/<path>")
    for host, upstream_port in upstreams:
        if host != BIND_ADDR_TOKEN and host not in allowed:
            errors.append("gateway: upstream host " + host + " is neither the bind-address token nor an allowed identifier")
        if port is None or int(upstream_port) != port:
            errors.append("gateway: upstream port %s does not equal the configured api server.port %s" % (upstream_port, port))
    return errors


# Per-unit hardening the manifest states (docs/dev-pg-candidate.md S2, D1, D5). Every key is exact.
UNIT_EXPECTATIONS = {
    UNIT: {
        # The API replica needs the Docker socket (inspect only) and full /proc visibility (D1).
        "SupplementaryGroups": "docker", "ProtectProc": "default", "ProcSubset": "all",
        "RestartPreventExitStatus": "3", "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
        # G1c (owner direction 2026-09-13): NO capability. PostgreSQL runs as this same uid
        # (check_identity), so /proc/<postgres pid>/ns/time is a same-uid read. Round 12:
        # the bounding set must be DECLARED EMPTY, not absent -- absent is systemd's full
        # default set, so the withdrawal would rest on non-root AND NoNewPrivileges holding.
        "AmbientCapabilities": None, "CapabilityBoundingSet": "",
    },
    UNIT_LIFECYCLE: {
        # The singleton needs neither the socket nor /proc: no docker group, invisible /proc (D5).
        "SupplementaryGroups": None, "ProtectProc": "invisible", "ProcSubset": "pid",
        "RestartPreventExitStatus": "3", "RestrictAddressFamilies": "AF_INET AF_INET6",
        # Same shape as the API replica (round 12): declared empty, never merely absent.
        "AmbientCapabilities": None, "CapabilityBoundingSet": "",
    },
}
UNIT_COMMON = {"NoNewPrivileges": "yes", "ProtectSystem": "strict", "ProtectHome": "yes", "PrivateTmp": "yes",
               "LockPersonality": "yes", "MemoryDenyWriteExecute": "yes", "SystemCallArchitectures": "native"}
# D8: exact Environment= lines both units must carry (libpq client-certificate probe under ProtectHome=yes).
UNIT_ENVIRONMENT = ("PGSSLCERT=/nonexistent/postgresql.crt", "PGSSLKEY=/nonexistent/postgresql.key")


def check_unit(text, name):
    errors = []
    conf = _parse_conf(text)
    where = "unit " + name + ": "
    if conf.get("User") in (None, "", "root"):
        errors.append(where + "a non-root User is required")
    for key, value in UNIT_COMMON.items():
        if conf.get(key) != value:
            errors.append(where + key + "=" + value + " required")
    for key, value in UNIT_EXPECTATIONS.get(name, {}).items():
        if value is None:
            if key in conf:
                errors.append(where + key + " must be absent (" + conf[key] + " found)")
        elif value == "":
            # Declared-and-empty, which is NOT the same as absent (D9, round 12): absent applies no
            # limit at all, i.e. the full default set. What this comparison needs is narrower than
            # "last wins" -- LAST ASSIGNMENT EMPTY implies the effective set is empty, which is what
            # systemd.exec(5) grants for an empty assignment ("the bounding set is reset to the
            # empty capability set, and all prior settings have no effect"); and any non-empty last
            # assignment leaves a non-empty effective set (OR-ed onto what preceded it, or the FULL
            # set for `~`), so refusing it is right too. So: SOUND AS A DECISION PROCEDURE for the
            # empty/non-empty predicate, NOT a faithful model of the value -- two non-empty
            # assignments are merged by OR rather than replaced (the specification's own example,
            # `CAP_A CAP_B` then `CAP_B CAP_C`, yields A, B and C), where last-wins reaches the same
            # verdict only because either value is refused anyway. The rule loses nothing by
            # admitting that, and a later reader must not generalise last-wins to list values.
            # Two method warnings for anyone re-running the proof on transient units (r12 review):
            # QUOTE a bare tilde -- an unquoted `~` is expanded by the shell and yields a
            # misleadingly EMPTY set, while a real trailing `~` resets to the FULL set (refused here
            # as non-empty); and `systemd-run`'s repeated `-p` flags REPLACE rather than OR-merge,
            # so a transient unit cannot by itself discriminate the two-non-empty case -- the
            # specification covers it and this rule refuses either way.
            if conf.get(key) != "":
                errors.append(where + key + "= must be present and EMPTY -- found "
                              + ("no such directive" if key not in conf else conf[key])
                              + "; an empty bounding set makes a future capability inert, which "
                              "absent does not: absent is the full default set, cap_sys_ptrace "
                              "included (D9)")
        elif conf.get(key) != value:
            errors.append(where + key + "=" + value + " required (" + str(conf.get(key)) + " found)")
    if "docker" in conf.get("SupplementaryGroups", "") and name != UNIT:
        errors.append(where + "docker group refused: only the API replica inspects the socket (D1)")
    for key in conf:
        if "Capabilit" in key and key not in UNIT_EXPECTATIONS.get(name, {}):
            errors.append(where + key + " refused: neither unit carries any capability, and the only "
                          "capability directive either may declare is the empty bounding set (D9/G1c)")
    if "ReadWritePaths=/var/run/docker.sock" in text:
        errors.append(where + "writable Docker socket refused")
    if "ReadWritePaths" in conf and conf["ReadWritePaths"]:
        errors.append(where + "ReadWritePaths must be empty: both units only read")
    if re.search(r"^\s*ExecStart=.*:[0-9]{2,5}\b", text, re.M) or re.search(r"--port\b", text):
        errors.append(where + "the listen port lives only in api.json server.port (D6)")
    # D8: libpq stat()s ~/.postgresql/postgresql.crt when sslcert is unset; under
    # ProtectHome=yes that is EPERM (fatal), so both probes point at a path that
    # yields ENOENT. HOME must not be redirected instead (broader, hides the cause).
    # systemd applies the LAST assignment of a variable (and _parse_conf keeps the last value of
    # every directive it checks by value), so the environment is reduced to a last-wins map first:
    # a later `Environment=PGSSLCERT=/root/...` overrides an earlier correct line and must fail.
    environment = {}
    for entry in re.findall(r"^\s*Environment=(.*)$", text, re.M):
        for assignment in entry.split():
            variable, _, value = assignment.partition("=")
            environment[variable.strip().strip('"')] = value.strip().strip('"')
    for required in UNIT_ENVIRONMENT:
        variable, _, value = required.partition("=")
        if environment.get(variable) != value:
            errors.append(where + "Environment=" + required + " required as the effective (last) assignment"
                          + " (libpq client-certificate probe under ProtectHome=yes, D8); found " + str(environment.get(variable)))
    if "HOME" in environment:
        errors.append(where + "Environment=HOME override refused: point PGSSLCERT/PGSSLKEY at /nonexistent instead (D8)")
    return errors


def check_estate_interpreter(estate):
    """D7: the estate ships its own CPython tree; the venv resolves only inside the estate.

    ProtectHome=yes hides every path under /home, so a venv whose interpreter or
    pyvenv.cfg `home =` points at a per-user toolchain fails at ExecStart. Checks:
    <estate>/venv/pyvenv.cfg exists and its `home` lies inside <estate>;
    every <estate>/venv/bin/python* resolves (realpath) inside <estate>; the
    interpreter tree <estate>/python carries a hash manifest SHA256SUMS.
    """
    errors = []
    estate = Path(estate).resolve()
    venv = estate / "venv"
    cfg = venv / "pyvenv.cfg"
    if not cfg.is_file():
        return ["estate: " + str(venv) + "/pyvenv.cfg missing"]
    home = None
    for line in cfg.read_text(errors="replace").splitlines():
        key, _, value = line.partition("=")
        if key.strip() == "home":
            home = value.strip()
    if home is None or not Path(home).is_absolute():
        errors.append("estate: pyvenv.cfg has no absolute home=")
    else:
        try:
            Path(home).resolve().relative_to(estate)
        except ValueError:
            errors.append("estate: pyvenv.cfg home= resolves outside the estate (" + home + "); ProtectHome=yes would hide it")
    pythons = sorted((venv / "bin").glob("python*")) if (venv / "bin").is_dir() else []
    if not pythons:
        errors.append("estate: venv/bin/python* missing")
    for python in pythons:
        try:
            python.resolve(strict=True).relative_to(estate)
        except (OSError, ValueError):
            target = os.readlink(python) if python.is_symlink() else str(python)
            errors.append("estate: venv/bin/" + python.name + " resolves outside the estate or is dangling (" + target + ")")
    manifest = estate / "python" / "SHA256SUMS"
    if not (estate / "python").is_dir() or not manifest.is_file():
        errors.append("estate: python/ interpreter tree with a SHA256SUMS hash manifest missing")
    return errors


def check_private(files, allowed=frozenset()):
    """Every private identifier must be absent, or listed literally in the allow-file."""
    errors = []
    for path in files:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        found = set()
        for label, pattern in PRIVATE:
            for match in pattern.finditer(text):
                token = match.group(1)
                if label == "UUID" and PLACEHOLDER_UUID.match(token):
                    continue
                if label == "64-hex" and (token in ALLOWED_DIGESTS or len(set(token)) == 1):
                    continue
                if label == "private hostname" and PLACEHOLDER_HOSTNAME.search(token):
                    continue
                if token in allowed:
                    continue
                found.add((label, token))
        for label, token in sorted(found):
            shown = token if label in ("DEV key id", "private hostname", "private address") else token[:12] + "…"
            errors.append("private identifier (" + label + ": " + shown + ") in " + Path(path).name + " is not in the allow-file")
    return errors


def manifest_entries(directory):
    directory = Path(directory)
    entries = {}
    for name in SHIPPED:
        entries["deployment/dev-pg/" + name] = sha256(directory / name)
    for name in COMPANIONS:
        path = ROOT / name
        if path.exists():
            entries[name] = sha256(path)
    return entries


def check_manifest(directory):
    path = Path(directory) / MANIFEST
    if not path.exists():
        # An instantiated estate directory carries no manifest; the shipped directory must.
        return ["manifest: " + MANIFEST + " missing"] if Path(directory).resolve() == DEFAULT_DIR.resolve() else []
    try:
        manifest = json.loads(path.read_text())
        files = manifest["files"]
    except (ValueError, KeyError, TypeError):
        return ["manifest: unreadable"]
    errors = []
    expected = manifest_entries(directory)
    for name, digest in expected.items():
        if files.get(name) != digest:
            errors.append("manifest: " + name + " digest mismatch or missing")
    for name in files:
        if name not in expected:
            errors.append("manifest: unknown entry " + name)
    return errors


def validate(directory=DEFAULT_DIR, strict=False, allowed=frozenset(), estate=None, version=None, source_config=None):
    directory = Path(directory)
    errors = []
    missing = [name for name in SHIPPED if not (directory / name).exists()]
    if missing:
        return ["missing shipped file: " + ", ".join(missing)]
    try:
        import yaml
        compose = yaml.safe_load((directory / COMPOSE).read_text())
    except Exception as error:
        return ["compose: does not parse: " + type(error).__name__]
    errors += check_compose(compose, strict, version)
    try:
        api = json.loads((directory / API_EXAMPLE).read_text())
        lifecycle = json.loads((directory / LIFECYCLE_EXAMPLE).read_text())
    except ValueError:
        return errors + ["config example: invalid JSON"]
    errors += check_postgres((directory / PG_CONF).read_text(), (directory / PG_HBA).read_text(), api)
    errors += check_config_examples(api, lifecycle)
    errors += check_gateway((directory / GATEWAY).read_text(), api_port(api), allowed)
    units = {UNIT: (directory / UNIT).read_text(), UNIT_LIFECYCLE: (directory / UNIT_LIFECYCLE).read_text()}
    errors += check_unit(units[UNIT], UNIT)
    errors += check_unit(units[UNIT_LIFECYCLE], UNIT_LIFECYCLE)
    errors += check_identity(compose, units, estate)
    scanned = [directory / name for name in SHIPPED]
    if directory.resolve() == DEFAULT_DIR.resolve() and (ROOT / DOC).exists():
        scanned.append(ROOT / DOC)
    errors += check_private(scanned, allowed)
    for value in _strings(compose):
        if re.search(r"(?i)(pgpassword|password=)", value):
            errors.append("compose: inline password refused")
            break
    errors += check_manifest(directory)
    if source_config is not None:
        errors += check_categories(api, source_config)
    if estate is not None:
        errors += check_estate_interpreter(estate)
        errors += check_estate_passwd(estate, compose)
        if source_config is None:
            errors.append("estate: --source-config <the existing source's deployment config> is required with --estate:"
                          " the PG source serves that config's category list (S5), checked for equality")
    return errors


def write_manifest(directory=DEFAULT_DIR):
    entries = manifest_entries(directory)
    document = {"schema_version": 1, "candidate": "relaybrain-dev-pg", "status": "PREPARED_NOT_EXECUTED",
                "files": dict(sorted(entries.items()))}
    (Path(directory) / MANIFEST).write_text(json.dumps(document, indent=2) + "\n")
    return document


def main(argv):
    strict = "--strict" in argv
    write = "--write-manifest" in argv
    allow_path = None
    estate = None
    source_config = None
    rest = []
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == "--allow-file":
            if not args:
                print("usage: --allow-file needs a path", file=sys.stderr)
                return 2
            allow_path = args.pop(0)
        elif arg == "--estate":
            if not args:
                print("usage: --estate needs a path", file=sys.stderr)
                return 2
            estate = args.pop(0)
        elif arg == "--source-config":
            if not args:
                print("usage: --source-config needs a path", file=sys.stderr)
                return 2
            source_config = args.pop(0)
        elif not arg.startswith("--"):
            rest.append(arg)
    if len(rest) > 1:
        print("usage: validate_dev_pg_candidate.py [--strict] [--allow-file F] [--estate E --source-config S] [--write-manifest] [DIR]",
              file=sys.stderr)
        return 2
    directory = Path(rest[0]) if rest else DEFAULT_DIR
    allowed, allow_digest = frozenset(), None
    if allow_path is not None:
        try:
            allowed, allow_digest = load_allow_file(allow_path)
        except (OSError, AllowFileRefused) as error:
            print("FAIL: " + (str(error) or "allow-file unreadable"), file=sys.stderr)
            return 1
    if write:
        write_manifest(directory)
    errors = validate(directory, strict, allowed, estate, source_config=source_config)
    for error in errors:
        print("FAIL: " + error, file=sys.stderr)
    if errors:
        return 1
    suffix = "" if allow_digest is None else " (allow-file sha256 " + allow_digest + ", %d identifiers)" % len(allowed)
    print("PASS: offline candidate shape only; the DEV PostgreSQL deployment remains PREPARED, NOT EXECUTED" + suffix)
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "src"))
    sys.exit(main(sys.argv[1:]))
