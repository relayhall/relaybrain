"""`relaybrain install`: the Solo-Compose and host-units installer (default-store design §9, §13 N6; D1 §3, §4).

Every step an operator would otherwise do by hand is a function here that issues exact commands through one runner
(`Runner`): the host check (D1 §4 step 1, DS §9.1 step 0), the clock helper and relaybrain-clockd (step 2), the overlay,
certificates, password files, PostgreSQL start, role provisioning and migrations (step 3), the clock soak (step 4), the
gateway and the registration bundle (step 5), the return bundle, the owner bootstrap and the login binding (step 6),
the lifecycle soak and the start of the lifecycle singleton and the API after a fresh checkpoint (step 6a), readiness
(step 7) and the embedder weights (DS §9.1 step 5). The runner is the one seam: tests pass a recording runner, the
operator's run passes the real one. Nothing is ever printed that is a secret; secrets live in files owned by the core's
PUID:PGID with mode 0600 and are mounted by path.

What this installer does NOT do, and says so where it applies:
- the smoke search (DS §9.1 step 6): /knowledge/search needs a caller assertion signed by the core's assertion key,
  which the installer never holds. `verify` checks readiness through the gateway and reports the smoke search as not
  run; the operator runs one search from RelayHall.
- the signed release manifest of the clock helper (D1 §3.7): no publisher-trust rule for RelayBrain artifacts exists
  yet. The helper's sha256 must be given out of band (`--clock-probe-sha256`); a digest read from the same place as
  the binary (an air-gapped bundle's manifest) is never accepted as the pin.
- the embedder runtime: `embedder` imports or downloads the pinned weights and records the acceptance; serving them
  and registering the provider are not part of this command.
"""
import argparse
import base64
import errno
import getpass
import hashlib
import ipaddress
import json
import os
import re
import secrets as _secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import clockd
from .foundation import embedding_models
from .foundation.postgres import clock_collector as cc
from .foundation.postgres import clockd_protocol
from .foundation.postgres.notes import declared_categories

# ---------------------------------------------------------------------------------------------------- constants

PROFILES = ("solo-compose", "host-units")
DEFAULT_PROFILE = "solo-compose"
STATE_FILE = "install-state.json"
OVERLAY_FILE = "docker-compose.relaybrain.yml"
PG_SERVICE = "relaybrain-pg"
API_SERVICE = "relaybrain-api"
LIFECYCLE_SERVICE = "relaybrain-lifecycle"
INGEST_SERVICE = "relaybrain-ingest"
DIGEST_SERVICE = "relaybrain-digest"
GATEWAY_SERVICE = "relaybrain-gateway"
EMBEDDER_SERVICE = "relaybrain-embedder"
EMBEDDER_PORT = 8081
LLAMACPP_IMAGE = embedding_models.LLAMACPP_IMAGE
INTERNAL_NETWORK = "relaybrain-internal"
DATA_VOLUME = "relaybrain-data"
DATA_MOUNT = "/var/lib/relaybrain"
DIGEST_SOCK_VOLUME = "relaybrain-digest-sock"
DIGEST_SOCKET_DIR = "/run/relaybrain-digest"
# The digest container's user, and the one source of the supervisor uid the ingest worker's DigesterClient expects on
# SO_PEERCRED (config/ingest.json digester.uid): both are written from this one number. Document door design 7.3 gives
# the supervisor only CAP_SETUID and CAP_SETGID and leaves its uid open; in a container only uid 0 holds them (Docker
# grants a non-root user no effective capability), so the uid follows the reviewed DD-3 container shape
# (deployment/digest/compose.digest.overlay.yml: user "0:0", cap_drop ALL, cap_add SETUID and SETGID) - a steering
# decision of 12 Nov on review round 1. tests/test_installer.py binds the Solo-Compose digest service to that file.
DIGEST_UID = DIGEST_GID = 0
DIGEST_USER = "%d:%d" % (DIGEST_UID, DIGEST_GID)
# The digester's worker slots, as in deployment/digest/compose.digest.overlay.yml: uid DIGEST_UID_BASE + slot, each with
# its own 256 MiB tmpfs /work/<slot> owned by that uid, mode 0700 (the supervisor refuses to start without them).
DIGEST_UID_BASE = 64100
DIGEST_SLOTS = 3
DIGEST_UNIT = "relaybrain-digest.service"
# CodeMap RM-6 (--with-codemap optional extension, Q1=A..Q6=A)
CODEMAP_SERVICE = "codemap-service"
CODEMAP_WORKER_SERVICE = "codemap-worker"
CODEMAP_QDRANT_SERVICE = "codemap-qdrant"
CODEMAP_QDRANT_IMAGE = "qdrant/qdrant:v1.18.3@sha256:0bd98fa7977f1e75694779359ca4e212822e5a71334e28421182f72f209d5286"
CODEMAP_QDRANT_PORT = 6333
CODEMAP_QDRANT_NOFILE = 65536
CODEMAP_QDRANT_VOLUME = "relaybrain-codemap-qdrant"
CODEMAP_QDRANT_MOUNT = "/qdrant/storage"
CODEMAP_SOCK_VOLUME = "relaybrain-codemap-sock"
CODEMAP_WORKER_SOCKET_DIR = "/run/relaybrain-codemap-worker"
CODEMAP_GUARDIAN_VOLUME = "relaybrain-codemap-guardian"
CODEMAP_GUARDIAN_SOCKET_DIR = "/run/relaybrain-codemap"
CODEMAP_MIRRORS_VOLUME = "relaybrain-codemap-mirrors"
CODEMAP_MIRRORS_MOUNT = "/var/lib/relaybrain-codemap/mirrors"
CODEMAP_MIRRORS_QUOTA_BYTES = 20 * (1024 ** 3)
CODEMAP_FORGE_CREDS_DIR = "forge-credentials"
CODEMAP_FORGE_CREDS_MOUNT = "/etc/relaybrain-codemap/forge-credentials"
CODEMAP_FORGE_CRED_NAME_RE = re.compile(r"^forge/[a-z0-9][a-z0-9._-]{0,62}$")
CODEMAP_SUPERVISOR_UID = CODEMAP_SUPERVISOR_GID = 0
CODEMAP_SUPERVISOR_USER = "%d:%d" % (CODEMAP_SUPERVISOR_UID, CODEMAP_SUPERVISOR_GID)
CODEMAP_UID_BASE = 64200
CODEMAP_EXTRACT_SLOTS = 1
CODEMAP_SERVICE_UNIT = "relaybrain-codemap-service.service"
CODEMAP_WORKER_UNIT = "relaybrain-codemap-worker.service"
CODEMAP_WORKER_ACCOUNT = "relaybrain-codemap-worker"
CODEMAP_IMAGE_BUILDS = (
    ("relaybrain-codemap-service", "Dockerfile.service"),
    ("relaybrain-codemap-worker", "Dockerfile.worker"),
)
SUPERUSER = "relaybrain_superuser"
DATABASE = "relaybrain"
CLOCKD_UNIT = "relaybrain-clockd.service"
HOST_UNITS = ("relaybrain-pg-source.service", "relaybrain-pg-lifecycle.service")
CLOCKD_SOCKET_DIR = "/run/relaybrain-clockd"
LIFECYCLE_MOUNT = "/run/relayhall-lifecycle"
SNAPSHOT_NAME = "snapshot.jwt"
GATEWAY_PORT = 8443
API_PORT = 8765
# Every image init builds: (image name, its Dockerfile in the source tree, its build stage or None for a single-stage
# file). The digest image has its own Dockerfile (own lock, licence policy and SBOM: document door design 7.2).
SOLO_DOCKERFILE = "deployment/solo-compose/Dockerfile"
IMAGE_BUILDS = ((API_SERVICE, SOLO_DOCKERFILE, API_SERVICE), (LIFECYCLE_SERVICE, SOLO_DOCKERFILE, LIFECYCLE_SERVICE),
                (INGEST_SERVICE, SOLO_DOCKERFILE, INGEST_SERVICE), (DIGEST_SERVICE, "Dockerfile.digest", None))

# Images are named by repository digest everywhere (pull, overlay, air-gapped load), with pull_policy never in the
# overlay, so Docker resolves exactly that content. PostgreSQL 16.15 + pgvector 0.8.7 is the digest CI runs. An
# air-gapped `docker load` keeps the repository digest only on the containerd image store, so on the classic store
# the reference does not resolve and the install refuses (docs/installer.md).
PG_IMAGE = "pgvector/pgvector:0.8.7-pg16@sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a"
GATEWAY_IMAGE = "nginx:1.27-alpine@sha256:4ff102c5d78d254a6f0da062b3cf39eaf07f01eec0927fd21e219d0af8bc0591"
SUPPORTED_ARCH = "amd64"

# The provisioning files past migration 8, in the order docs/migration-runner.md "Roles past migration 8" gives.
STORE_PROVISIONING = ("provision-store.sql", "provision-erasure.sql", "provision-notes.sql", "provision-neighbourhood.sql",
                      "provision-store-capabilities.sql", "provision-ingest.sql", "provision-governor.sql",
                      "provision-documents.sql", "provision-documents-ingest.sql", "provision-cutover.sql",
                      "provision-native-notes-stats.sql")
CODEMAP_BASE_PROVISIONING = "provision-codemap-base.sql"
# Every login the provisioning files create, with the password file the installer writes for it.
LOGIN_PASSWORD_FILES = (
    ("relaybrain_migration_owner", "migration.pw"),
    ("relaybrain_lifecycle", "lifecycle.pw"),
    ("relaybrain_native", "native.pw"),
    ("relaybrain_channel", "channel.pw"),
    ("relaybrain_ingest", "ingest.pw"),
    ("relaybrain_store_reader", "store_reader.pw"),
    ("relaybrain_erasure", "erasure.pw"),
    ("relaybrain_governor", "governor.pw"),
    ("relaybrain_governor_reader", "governor_reader.pw"),
    ("relaybrain_archive_auditor", "archive_auditor.pw"),
)
# The CodeMap login exists only when the --with-codemap extension is enabled (provision-codemap-base.sql creates it);
# CodeMap is OFF by default, so neither its role, its password file nor its password sync is part of a base install.
CODEMAP_LOGIN_PASSWORD_FILES = (("relaybrain_codemap", "codemap.pw"),)
CAPABILITY_OWNER_ROLES = (
    "relaybrain_capability_owner",
    "relaybrain_channel_owner",
    "relaybrain_native_owner",
    "relaybrain_lexical_owner",
    "relaybrain_vector_owner",
)
ALL_STORE_ROLES = tuple(r for r, _f in LOGIN_PASSWORD_FILES) + CAPABILITY_OWNER_ROLES
SUPERUSER_PASSWORD_FILE = "pg_superuser.pw"
CHANNEL_SECRET_FILE = "channel.secret"
EMBEDDER_SECRET_FILE = "embedder.pw"
EMBEDDER_CA_FILE = "public/embedder-ca.pem"
EMBEDDER_CERT_FILE = "tls/embedder.pem"
EMBEDDER_KEY_FILE = "tls/embedder-key.pem"
EMBEDDER_SECRET_REF = "secret-ref:relaybrain/embedder"
# `embedder --adopt` (stand-alone design v0.2 G4, slice S1): a hand-built host-units estate has no install-state.json.
# The adopted facts are recorded here instead, never in STATE_FILE (no other installer step runs on such an estate).
ADOPTION_FILE = "embedder-adoption.json"
# The copies of the two configuration files as they were before the first adopted write: the act-A way back.
ADOPT_BACKUP_SUFFIX = ".pre-embedder"
# The host unit template for the embedder of a host-units estate (rendered into the estate; installing it is the
# operator's act).
EMBEDDER_UNIT_TEMPLATE = "deployment/embedder/relaybrain-embedder.service"
EMBEDDER_UNIT_RENDERED = "units/relaybrain-embedder.service"
EMBEDDER_DEFAULT_THREADS = 8
UNIT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._-]{0,120}\.service")
# The driver types `embedder --adopt` accepts in an existing config/api.json (runtime_pg._build_drivers); a test fixture
# driver (qdrant-fixture) or an unknown type is refused, never carried into production.
ADOPT_DRIVER_TYPES = ("lexical", "vector", "keyword-only", "kf")
# The secret files each long-running container reads (its configuration names exactly these); a one-off `compose run`
# that needs another (the migration runner, the owner bootstrap) mounts that one file for its own run only.
API_SECRET_FILES = ("native.pw", "channel.pw", CHANNEL_SECRET_FILE)
LIFECYCLE_SECRET_FILES = ("lifecycle.pw",)
INGEST_SECRET_FILES = ("ingest.pw",)
CODEMAP_HMAC_SECRET_FILE = "codemap_hmac.secret"
CODEMAP_SECRET_FILES = ("codemap.pw", CODEMAP_HMAC_SECRET_FILE)
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")

REGISTRATION_SCHEMA_V1 = "rh.knowledge-source.registration/1"
REGISTRATION_SCHEMA_V2 = "rh.knowledge-source.registration/2"
RETURN_SCHEMA = "rh.knowledge-source.return/1"
REGISTRATION_FIELDS_V1 = ("schema", "name", "slug", "description", "endpoint", "getEndpoint", "writeEndpoint",
                          "descriptor", "certificateSha256")
REGISTRATION_FIELDS_V2 = REGISTRATION_FIELDS_V1 + ("certificatePem",)
RETURN_FIELDS = ("schema", "serviceId", "audience", "issuer", "certificateSha256", "credentialReference",
                 "assertionKeys", "lifecycleKey")
RETURN_JWK_MEMBERS = ("kty", "crv", "x", "kid", "alg", "use")
CREDENTIAL_REFERENCE_PREFIX = "knowledge-source/"
REGISTRATION_MAX_BYTES = 300 * 1024
CERTIFICATE_PEM_MAX = 16384
CERT_VALIDITY_DAYS = 730
CERT_RENEW_DAYS = 30
SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
KID = re.compile(r"[A-Za-z0-9._-]{1,64}")
HEX64 = re.compile(r"[0-9a-f]{64}")
PEM_BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----")
AIRGAP_SCHEMA = "relaybrain-airgap-bundle/1"
AIRGAP_IMAGES = ("images/relaybrain-api.tar", "images/relaybrain-lifecycle.tar", "images/relaybrain-ingest.tar",
                 "images/relaybrain-digest.tar", "images/pgvector.tar", "images/gateway.tar", "images/llamacpp.tar")
CODEMAP_AIRGAP_IMAGES = ("images/relaybrain-codemap-service.tar", "images/relaybrain-codemap-worker.tar",
                         "images/qdrant.tar")
MAX_JSON_BYTES = 300 * 1024
MAX_SNAPSHOT_BYTES = 12 * 1024 * 1024
CHECKPOINT_WAIT_SECONDS = 300
# Licence pages the embedder prompt shows next to the profile's terms (DS §6.2 "Weights").
LICENCE_LINKS = {
    "Apache-2.0": "https://www.apache.org/licenses/LICENSE-2.0",
    "Gemma Prohibited Use Policy": "https://ai.google.dev/gemma/prohibited_use_policy",
    "MIT": "https://opensource.org/license/mit",
}


class InstallerRefused(ValueError):
    """A named refusal: nothing unsafe was committed. Exit status 3."""


def _require(condition, reason):
    if not condition:
        raise InstallerRefused(reason)


# ---------------------------------------------------------------------------------------------------- assets

# The deployment files the installer writes or runs, by name -> their path in the RelayBrain source tree (--source-dir).
# They are read from the tree, never copied into the package: the ratified and proposal provisioning files must have
# exactly one copy in the repository (tests/test_ratified_0014.py, tests/test_notes.py and their siblings).
ASSET_SOURCES = {
    "postgresql.conf": "deployment/dev-pg/postgresql.dev-pg.conf",
    "pg_hba.conf": "deployment/dev-pg/pg_hba.dev-pg.conf",
    "relaybrain-clockd.service": "deployment/clockd/relaybrain-clockd.service",
    "relaybrain-pg-source.service": "deployment/dev-pg/relaybrain-pg-source.service",
    "relaybrain-pg-lifecycle.service": "deployment/dev-pg/relaybrain-pg-lifecycle.service",
    "preflight_content_dir.py": "deployment/content-store/preflight_content_dir.py",
    "clock_probe.c": "scripts/clock_probe.c",
    **{"target-roles/" + name: "deployment/target-roles/" + name for name in (
        "provision-vector.sql", "provision.sql", "bind-logins.sql", "canary.sql", CODEMAP_BASE_PROVISIONING) + STORE_PROVISIONING},
}


def source_tree(path):
    """A RelayBrain source tree: every deployment file the installer uses is present in it."""
    root = real_root(path, "--source-dir")
    for rel in ASSET_SOURCES.values():
        _require(os.path.isfile(root / rel) and not os.path.islink(root / rel),
                 "--source-dir is not a RelayBrain source tree (no %s)" % rel)
    return str(root)


def asset_bytes(source, name):
    _require(name in ASSET_SOURCES, "unknown installer asset " + repr(name))
    return read_regular(os.path.join(source, ASSET_SOURCES[name]), 4 << 20)


CODEMAP_ASSET_PATHS = {
    "dockerfile_service": "Dockerfile.service",
    "dockerfile_worker": "Dockerfile.worker",
    "migration_0001": "src/relaybrain_codemap/migrations/sql/0001_codemap_initial.sql",
    "provision_codemap": "deployment/roles/provision-codemap.sql",
    "unit_service": "deployment/systemd/relaybrain-codemap-service.service",
    "unit_worker": "deployment/systemd/relaybrain-codemap-worker.service",
}


# CodeMap remains OFF by default unless `init --with-codemap` or `codemap-enable` is invoked explicitly (E1188).
CODEMAP_ENABLE_PERMITTED = True


def require_codemap_enable_permitted():
    _require(CODEMAP_ENABLE_PERMITTED is True, "CodeMap enablement is disabled. Nothing was changed.")


def codemap_enabled(state):
    return bool((state.get("codemap") or {}).get("enabled"))


def login_password_files(state):
    """The logins whose passwords this estate syncs: the base set, plus the CodeMap login only when it is enabled."""
    return LOGIN_PASSWORD_FILES + (CODEMAP_LOGIN_PASSWORD_FILES if codemap_enabled(state) else ())


def store_roles(state):
    """Every store role a restore must find: the base set, plus the CodeMap login only when it is enabled."""
    return ALL_STORE_ROLES + (tuple(r for r, _f in CODEMAP_LOGIN_PASSWORD_FILES) if codemap_enabled(state) else ())


def codemap_forbidden_uids(puid, cas_owner=None):
    cas_uid = puid if cas_owner is None else cas_owner
    return ",".join(str(u) for u in (puid, cas_uid, *(DIGEST_UID_BASE + slot for slot in range(DIGEST_SLOTS))))


def codemap_source_tree(path):
    """A relaybrain-codemap source tree: every deployment/migration file the extension needs is present."""
    root = real_root(path, "--codemap-source-dir")
    for rel in CODEMAP_ASSET_PATHS.values():
        _require(os.path.isfile(root / rel) and not os.path.islink(root / rel),
                 "--codemap-source-dir is not a relaybrain-codemap source tree (no %s)" % rel)
    return str(root)


def codemap_asset_bytes(source, name):
    _require(name in CODEMAP_ASSET_PATHS, "unknown codemap asset " + repr(name))
    return read_regular(os.path.join(source, CODEMAP_ASSET_PATHS[name]), 4 << 20)


# ---------------------------------------------------------------------------------------------------- files (B10)

def _clean_relative(rel):
    """A relative path inside a root: no absolute path, no '..' or '.', no empty component, no backslash or NUL."""
    _require(type(rel) is str and 0 < len(rel) <= 512 and not rel.startswith("/") and "\\" not in rel
             and "\0" not in rel, "path %r is not a clean relative path" % (rel,))
    parts = rel.split("/")
    _require(all(part not in ("", ".", "..") for part in parts), "path %r is not a clean relative path" % (rel,))
    return parts


def real_root(path, what):
    """An absolute directory whose every component is a real directory (no symbolic link anywhere on the way)."""
    _require(type(path) is str and os.path.isabs(path) and "\0" not in path, what + " must be an absolute path")
    norm = os.path.normpath(path)
    _require(os.path.realpath(norm) == norm, what + " must not pass through a symbolic link: " + path)
    info = os.lstat(norm) if os.path.lexists(norm) else None
    _require(info is not None and stat.S_ISDIR(info.st_mode), what + " is not a directory: " + path)
    return Path(norm)


def _walk(root, parts, *, create_dirs=False, dir_mode=0o755):
    """root/parts[0]/.../parts[-1]: every existing intermediate component is a directory and no component is a link."""
    current = Path(root)
    for index, part in enumerate(parts):
        current = current / part
        last = index == len(parts) - 1
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            info = None
        if info is not None:
            _require(not stat.S_ISLNK(info.st_mode), "refused symbolic link at " + str(current))
            if not last:
                _require(stat.S_ISDIR(info.st_mode), "not a directory: " + str(current))
        elif not last:
            _require(create_dirs, "missing directory: " + str(current))
            os.mkdir(current, dir_mode)
    return current


def open_nofollow(path, flags, mode=0o600):
    """os.open that never follows a symbolic link in the last component (ELOOP becomes a named refusal)."""
    try:
        return os.open(str(path), flags | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), mode)
    except OSError as error:
        # O_NOFOLLOW on a link: ELOOP, or ENOTDIR together with O_DIRECTORY.
        if error.errno == errno.ELOOP or (error.errno == errno.ENOTDIR and os.path.islink(str(path))):
            raise InstallerRefused("refused symbolic link at " + str(path)) from None
        raise


class Estate:
    """The installer's directory. Every write stays inside it and never follows a symbolic link. Mode and owner are
    set through a descriptor opened without following a link (`os.fchmod`, and `chown(fd, uid, gid)`: os.fchown in an
    install, a recorder in tests), never by path, so a path swapped for a link after the check cannot redirect them."""

    def __init__(self, root, *, chown=os.fchown):
        self.root = real_root(root, "estate")
        self.chown = chown

    def path(self, rel):
        return _walk(self.root, _clean_relative(rel))

    def entry(self, rel):
        """The path of an entry that may be absent or a stale link: every directory on the way is checked, the last
        component is not (the caller removes or creates it without following a link)."""
        parts = _clean_relative(rel)
        return _walk(self.root, parts[:-1]) / parts[-1] if len(parts) > 1 else self.root / parts[0]

    def ensure_dir(self, rel, mode, owner=None):
        target = _walk(self.root, _clean_relative(rel), create_dirs=True)
        try:
            os.mkdir(target, mode)
        except FileExistsError:
            pass
        fd = open_nofollow(target, os.O_RDONLY | os.O_DIRECTORY)
        try:
            _require(stat.S_ISDIR(os.fstat(fd).st_mode), "not a directory: " + str(target))
            os.fchmod(fd, mode)
            if owner is not None:
                self.chown(fd, owner[0], owner[1])
        finally:
            os.close(fd)
        return target

    def own(self, rel, mode, owner):
        """An existing regular file (a re-run of init): mode and owner set through a descriptor, a link refused."""
        target = self.path(rel)
        fd = open_nofollow(target, os.O_RDONLY | os.O_NONBLOCK)
        try:
            _require(stat.S_ISREG(os.fstat(fd).st_mode), "not a regular file: " + str(target))
            os.fchmod(fd, mode)
            self.chown(fd, owner[0], owner[1])
        finally:
            os.close(fd)
        return target

    def write(self, rel, data, mode, owner=None):
        target = _walk(self.root, _clean_relative(rel), create_dirs=False)
        try:
            info = os.lstat(target)
            _require(stat.S_ISREG(info.st_mode), "refused to replace a non-regular file: " + str(target))
        except FileNotFoundError:
            pass
        fd, tmp = tempfile.mkstemp(prefix=".rb-install-", dir=str(target.parent))
        try:
            os.fchmod(fd, mode)
            if owner is not None:
                self.chown(fd, owner[0], owner[1])
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.replace(tmp, target)
        except BaseException:
            if fd is not None:
                os.close(fd)
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return target

    def write_json(self, rel, doc, mode, owner=None):
        return self.write(rel, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode, owner)

    def read(self, rel, maximum=MAX_JSON_BYTES):
        return read_regular(str(self.path(rel)), maximum)

    def read_json(self, rel):
        return parse_json(self.read(rel), rel)


def read_regular(path, maximum):
    """A bounded read of a regular file that is not a symbolic link, reached through no symbolic link."""
    _require(type(path) is str and os.path.isabs(path), "path must be absolute: %r" % (path,))
    norm = os.path.normpath(path)
    _require(os.path.realpath(norm) == norm, "refused symbolic link on the way to " + path)
    try:
        fd = os.open(norm, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError as error:
        raise InstallerRefused("unreadable: %s (%s)" % (path, errno.errorcode.get(error.errno, error.errno))) from None
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode), "not a regular file: " + path)
        _require(info.st_size <= maximum, "file larger than %d bytes: %s" % (maximum, path))
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
            _require(sum(map(len, chunks)) <= maximum, "file larger than %d bytes: %s" % (maximum, path))
        return b"".join(chunks)
    finally:
        os.close(fd)


def parse_json(raw, what):
    def pairs(items):
        out = {}
        for key, value in items:
            _require(key not in out, "duplicate key %r in %s" % (key, what))
            out[key] = value
        return out
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, ValueError):
        raise InstallerRefused("invalid JSON: " + what) from None


def sha256_file(path, maximum):
    return hashlib.sha256(read_regular(path, maximum)).hexdigest()


# ---------------------------------------------------------------------------------------------------- the runner

class Runner:
    """Runs one fixed argv (never a shell on the host). `secret=True` keeps stderr out of the refusal text, for commands
    whose input carries a password. `user` runs the command as (uid, gid) with no supplementary groups."""

    def __init__(self, log=None):
        self.log = log

    def __call__(self, argv, *, input_bytes=None, timeout=900, user=None, secret=False, interactive=False):
        _require(type(argv) is list and argv and all(type(a) is str for a in argv), "runner argv")
        if self.log is not None:
            self.log.write("+ " + " ".join(argv) + "\n")
            self.log.flush()
        kwargs = {}
        if user is not None:
            kwargs.update(user=user[0], group=user[1], extra_groups=[])
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
               "LC_ALL": "C.UTF-8", "HOME": "/nonexistent" if user is not None else os.environ.get("HOME", "/root")}
        for passthrough in ("DOCKER_HOST", "XDG_RUNTIME_DIR"):
            if passthrough in os.environ:
                env[passthrough] = os.environ[passthrough]
        if interactive:
            completed = subprocess.run(argv, timeout=timeout, env=env, check=False, **kwargs)
            _require(completed.returncode == 0, "%s exited %d" % (" ".join(argv[:3]), completed.returncode))
            return b""
        completed = subprocess.run(argv, input=input_bytes if input_bytes is not None else b"",
                                   capture_output=True, timeout=timeout, env=env, check=False, **kwargs)
        if completed.returncode != 0:
            detail = "" if secret else ": " + completed.stderr.decode("utf-8", "replace").strip()[-600:]
            raise InstallerRefused("%s exited %d%s" % (" ".join(argv[:4]), completed.returncode, detail))
        return completed.stdout


# ---------------------------------------------------------------------------------------------------- host check (B1, B2)

class HostProbes:
    """The real host reads of D1 §4 step 1 / DS §9.1 step 0. Each method returns the observed fact or raises
    InstallerRefused with a named reason; none defaults to a passing value."""

    def __init__(self, runner):
        self.run = runner

    def platform(self):
        return sys.platform

    def euid(self):
        return os.geteuid()

    def systemd(self):
        return os.path.isdir("/run/systemd/system")

    def discipline_daemon(self):
        """(unit, InvocationID) of the one active discipline daemon, through the same parser clockd uses."""
        try:
            raw = cc.bounded(["/usr/bin/systemctl", "show", *cc.DAEMONS, "--property=Id,ActiveState,InvocationID"],
                             time.monotonic() + 5)
            return cc.active_daemon(cc.daemon_blocks(raw))
        except cc.ClockUnavailable:
            raise InstallerRefused("no single active discipline daemon (exactly one of %s must be active)"
                                   % ", ".join(cc.DAEMONS)) from None

    def chrony_rtcsync(self):
        try:
            return cc.chrony_rtcsync()
        except cc.ClockUnavailable as error:
            raise InstallerRefused("chrony configuration: " + str(error)) from None

    def synchronized(self):
        """The kernel's synchronization flag as systemd reads it (adjtimex: not TIME_ERROR). Only 'yes' passes."""
        try:
            raw = cc.bounded(["/usr/bin/timedatectl", "show", "--property=NTPSynchronized", "--value"],
                             time.monotonic() + 5)
        except cc.ClockUnavailable:
            return False
        return raw.strip() == b"yes"

    def docker_info(self):
        raw = self.run(["docker", "info", "--format", "{{json .}}"], timeout=30)
        doc = parse_json(raw, "docker info")
        _require(type(doc) is dict, "docker info is not an object")
        return doc

    def inspect(self, ref):
        doc = parse_json(self.run(["docker", "inspect", "--type", "container", ref], timeout=30), "docker inspect")
        _require(type(doc) is list and len(doc) == 1 and type(doc[0]) is dict, "docker inspect " + ref)
        return doc[0]

    def containers(self, project, service):
        raw = self.run(["docker", "ps", "--no-trunc", "--format", "{{.ID}}",
                        "--filter", "label=com.docker.compose.project=" + project,
                        "--filter", "label=com.docker.compose.service=" + service], timeout=30)
        return [line for line in raw.decode("ascii", "replace").split() if line]

    def process_ids(self, pid):
        """(real uid, real gid) of a host process, from /proc/<pid>/status."""
        text = Path("/proc", str(int(pid)), "status").read_text()
        uid = gid = None
        for line in text.splitlines():
            if line.startswith("Uid:"):
                uid = int(line.split()[1])
            elif line.startswith("Gid:"):
                gid = int(line.split()[1])
        _require(uid is not None and gid is not None, "process %d status unreadable" % pid)
        return uid, gid

    def account_refusal(self, uid, projects):
        def container_project(container_id):
            try:
                labels = self.inspect(container_id)["Config"]["Labels"] or {}
            except (InstallerRefused, KeyError, TypeError):
                return False
            return labels.get("com.docker.compose.project") in projects
        return clockd.account_refusal(uid, os.getpid(), container_project)

    def uid_known(self, uid):
        import pwd  # noqa: PLC0415
        try:
            pwd.getpwuid(uid)
            return True
        except KeyError:
            return False

    def gid_known(self, gid):
        import grp  # noqa: PLC0415
        try:
            grp.getgrgid(gid)
            return True
        except KeyError:
            return False

    def passwd_entry(self, name):
        for line in Path("/etc/passwd").read_text(errors="replace").splitlines():
            fields = line.split(":")
            if len(fields) == 7 and fields[0] == name:
                return fields
        return None


def check_docker_engine(info):
    """Rootful Docker Engine without userns-remap, not Docker Desktop (D1 §2, §3.1, §4 step 1)."""
    options = [str(x) for x in (info.get("SecurityOptions") or [])]
    _require("docker desktop" not in str(info.get("OperatingSystem") or "").lower(),
             "Docker Desktop is not supported (D1 §2): a Linux host with Docker Engine is required")
    _require(not any(option.startswith("name=rootless") for option in options),
             "rootless Docker is not supported (D1 §3.1): the peer uid check needs a rootful engine")
    _require(not any(option.startswith("name=userns") for option in options),
             "Docker with userns-remap is not supported (D1 §3.1): the peer uid reads as the overflow uid")


def check_clock(probes):
    """Exactly one active discipline daemon (chrony only with rtcsync) and a synchronized kernel clock."""
    unit, _invocation = probes.discipline_daemon()
    if unit in cc.CHRONY_UNITS:
        _require(probes.chrony_rtcsync() is True, "chrony is active without rtcsync (D1 §3.2)")
    _require(probes.synchronized() is True, "the kernel clock is not synchronized (D1 §4 step 1)")
    return unit


def backend_identity(probes, project, service):
    """The core backend's PUID:PGID, read from its running main process (D1 §3.4), and its network."""
    found = probes.containers(project, service)
    _require(len(found) == 1, "the RelayHall stack is not running: %d containers of %s/%s" % (len(found), project, service))
    doc = probes.inspect(found[0])
    pid = doc.get("State", {}).get("Pid")
    _require(type(pid) is int and pid > 0 and doc["State"].get("Running") is True, "the core backend is not running")
    uid, gid = probes.process_ids(pid)
    _require(uid > 0 and gid > 0, "the core backend runs as root; RelayBrain needs the core's non-root PUID:PGID")
    networks = sorted((doc.get("NetworkSettings") or {}).get("Networks") or {})
    return {"container": found[0], "puid": uid, "pgid": gid, "networks": networks}


def check_host(probes, profile, *, core_project="relayhall", backend_service="relayhall-backend", service_user=None):
    """D1 §4 step 1 (solo-compose) / DS §9.1 step 0 (host-units). Returns the facts the next steps use."""
    _require(profile in PROFILES, "unknown profile %r" % (profile,))
    _require(str(probes.platform()).startswith("linux"), "a Linux host is required")
    _require(probes.euid() == 0, "run the installer as root: it installs a systemd unit and gives files to PUID:PGID")
    _require(probes.systemd() is True, "systemd is required")
    daemon = check_clock(probes)
    check_docker_engine(probes.docker_info())
    facts = {"profile": profile, "daemon": daemon}
    if profile == "solo-compose":
        backend = backend_identity(probes, core_project, backend_service)
        refusal = probes.account_refusal(backend["puid"], (core_project,))
        _require(refusal is None, "the core's uid %d cannot run clockd: %s (D1 §3.1)" % (backend["puid"], refusal))
        facts.update(puid=backend["puid"], pgid=backend["pgid"], core_project=core_project,
                     core_networks=backend["networks"])
    else:
        _require(type(service_user) is str and service_user, "host-units needs --service-user")
        entry = probes.passwd_entry(service_user)
        _require(entry is not None, "no such service user: " + service_user)
        _require(entry[6] in clockd.NOLOGIN_SHELLS, "service user %s has a login shell" % service_user)
        uid, gid = int(entry[2]), int(entry[3])
        _require(uid > 0 and gid > 0, "the service user must not be root")
        facts.update(puid=uid, pgid=gid, service_user=service_user)
    return facts


# ---------------------------------------------------------------------------------------------------- certificates

def _san(names):
    entries, seen = [], set()
    for name in names:
        if name in seen:
            continue
        seen.add(name)
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            entries.append(x509.DNSName(name))
    _require(entries, "a certificate needs at least one name")
    return x509.SubjectAlternativeName(entries)


def _key_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def make_pg_tls(names, *, now=None):
    """A CA and a server certificate for PostgreSQL (verify-full against `names`). Returns PEM bytes."""
    now = now or datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "RelayBrain PostgreSQL CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
          .not_valid_after(now + timedelta(days=3650))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                       encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    server = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
              .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=CERT_VALIDITY_DAYS))
              .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
              .add_extension(_san(names), critical=False)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
              .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    return {"ca": ca.public_bytes(pem), "ca_key": _key_pem(ca_key), "server": server.public_bytes(pem),
            "server_key": _key_pem(key)}


def make_gateway_certificate(names, *, now=None, days=CERT_VALIDITY_DAYS):
    """The gateway's self-signed leaf (D1 §3.5): its SAN carries the registered endpoint's exact host name."""
    now = now or datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(_san(names), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    return {"pem": pem, "key": _key_pem(key),
            "sha256": hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
            "not_after": cert.not_valid_after_utc.isoformat()}


def display_fingerprint(digest):
    upper = digest.upper()
    return ":".join(upper[i:i + 2] for i in range(0, 64, 2))


def parse_certificate(pem_text, *, now=None):
    """The core's endpoint-certificate rule: exactly one PEM CERTIFICATE block, at most 16384 characters, current."""
    _require(type(pem_text) is str and 0 < len(pem_text) <= CERTIFICATE_PEM_MAX, "certificate PEM size")
    blocks = list(PEM_BLOCK.finditer(pem_text))
    _require(len(blocks) == 1 and blocks[0].group(1) == "CERTIFICATE" and not PEM_BLOCK.sub("", pem_text).strip(),
             "exactly one PEM CERTIFICATE block (no chain, no key)")
    try:
        cert = x509.load_pem_x509_certificate(pem_text.encode("ascii"))
    except ValueError:
        raise InstallerRefused("not an X.509 certificate") from None
    now = now or datetime.now(timezone.utc)
    _require(cert.not_valid_before_utc <= now <= cert.not_valid_after_utc, "certificate is not current")
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = {n.lower() for n in san.get_values_for_type(x509.DNSName)}
        names |= {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
    except x509.ExtensionNotFound:
        names = set()
    return {"sha256": hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(), "names": names,
            "not_after": cert.not_valid_after_utc}


def _endpoint(url, what):
    _require(type(url) is str and 0 < len(url) <= 2048, what + " must be a URL")
    parts = urllib.parse.urlsplit(url)
    _require(parts.scheme == "https" and parts.hostname, what + " must be an https URL with a host")
    _require(parts.username is None and parts.password is None and not parts.query and not parts.fragment,
             what + " carries credentials, a query or a fragment")
    host = parts.hostname.lower()
    _require(host != "localhost", what + ": loopback refused")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    _require(address is None or not (address.is_loopback or address.is_unspecified or address.is_link_local),
             what + ": loopback, unspecified or link-local address refused")
    return host


# ---------------------------------------------------------------------------------------------------- bundles

def _build_knowledge_descriptor(state, base_endpoint=None, api_cfg=None, ingest_cfg=None):
    """Build exact descriptor.knowledgeSource and writeEndpoint reflecting what this estate currently serves (E1119, E1120)."""
    from .foundation.postgres.native import LARGE_MEDIA_CATEGORY
    from .foundation.postgres.notes import derive_api_categories
    from .governor import DOC_ALLOWED_MEDIA_TYPES, DOC_DEFAULT_MAX_BYTES
    read_only = bool(state.get("read_only"))
    digester_chosen = bool(state.get("digester"))
    cm_on = codemap_enabled(state) or bool(((api_cfg or {}).get("codemap") or {}).get("enabled")) or ("relaybrain:codemap" in list((api_cfg or {}).get("categories") or ()))
    cats = derive_api_categories((api_cfg or {}).get("categories"), ingest_cfg=ingest_cfg, codemap_enabled=cm_on)
    if not read_only and digester_chosen and LARGE_MEDIA_CATEGORY not in cats:
        cats.append(LARGE_MEDIA_CATEGORY)
    cm_on = cm_on or ("relaybrain:codemap" in cats)
    classes = [{"key": "documents", "content": "mixed"}]
    if cm_on:
        classes.append({"key": "codemap", "content": "code"})
        if "relaybrain:codemap" not in cats:
            cats.append("relaybrain:codemap")
    erasure_kinds = ["note", "document"] if (not read_only and digester_chosen) else ["note"]
    ks = {
        "protocol_version": 2,
        "compartment_mode": "dynamic-opaque",
        "classes": classes,
        "compartments": [],
        "categories": sorted(cats),
        "notes": {
            "protocol_version": 1,
            "neighbourhood": True,
            "links": True,
            "list": True,
            "backlinks": True,
            "edges": True,
        },
        "erasure": {"protocol_version": 1, "kinds": erasure_kinds},
    }
    write_endpoint = None
    if not read_only and base_endpoint:
        write_endpoint = base_endpoint + "/knowledge/write"
        if digester_chosen:
            from .foundation.postgres.digestion_settings import default_settings, descriptor_digestion
            doc_cfg = (api_cfg or {}).get("documents") or {}
            digestion_cfg = default_settings()
            digestion_cfg["ocr"]["enabled"] = bool(doc_cfg.get("ocr", True))
            ks["write"] = {
                "protocol_version": 1,
                "kinds": ["note", "document"],
                "door_revision": 2,
                "document": {
                    "maxBytes": int(doc_cfg.get("max_bytes", DOC_DEFAULT_MAX_BYTES)),
                    "mediaTypes": sorted(DOC_ALLOWED_MEDIA_TYPES),
                    "digestion": descriptor_digestion(digestion_cfg, layout="docling"),
                },
            }
        else:
            ks["write"] = {
                "protocol_version": 1,
                "kinds": ["note"],
                "door_revision": 2,
            }
    return write_endpoint, ks


def build_registration_bundle(*, name, slug, endpoint, get_endpoint, certificate_pem, description="",
                              write_endpoint=None, descriptor_knowledge=None):
    """The two-way registration bundle, format /2 (D1 §3.5, E1120): the gateway certificate PEM next to its sha256."""
    info = parse_certificate(certificate_pem)
    ks = descriptor_knowledge if descriptor_knowledge is not None else {
        "protocol_version": 2, "compartment_mode": "dynamic-opaque", "classes": [{"key": "notes", "content": "docs"}],
        "compartments": [], "categories": list(declared_categories(["relaybrain:note"])),
    }
    bundle = {
        "schema": REGISTRATION_SCHEMA_V2, "name": name, "slug": slug, "description": description,
        "endpoint": endpoint, "getEndpoint": get_endpoint, "writeEndpoint": write_endpoint,
        "descriptor": {"options": [], "knowledgeSource": ks},
        "certificateSha256": info["sha256"], "certificatePem": certificate_pem,
    }
    return validate_registration_bundle(bundle)


def validate_registration_bundle(bundle, *, now=None):
    _require(type(bundle) is dict, "registration bundle must be an object")
    _require(len(json.dumps(bundle).encode("utf-8")) <= REGISTRATION_MAX_BYTES, "registration bundle too large")
    schema = bundle.get("schema")
    _require(schema in (REGISTRATION_SCHEMA_V1, REGISTRATION_SCHEMA_V2), "registration bundle schema")
    allowed = REGISTRATION_FIELDS_V2 if schema == REGISTRATION_SCHEMA_V2 else REGISTRATION_FIELDS_V1
    _require(set(bundle) <= set(allowed), "unknown registration bundle fields")
    _require(type(bundle.get("name")) is str and 1 <= len(bundle["name"].strip()) <= 128, "bundle name")
    _require(bundle.get("slug") is None or (type(bundle["slug"]) is str and SLUG.fullmatch(bundle["slug"])),
             "bundle slug")
    _require(type(bundle.get("certificateSha256")) is str and HEX64.fullmatch(bundle["certificateSha256"]),
             "bundle certificateSha256")
    urls = [bundle.get("endpoint")] + [bundle[k] for k in ("getEndpoint", "writeEndpoint") if bundle.get(k) is not None]
    hosts = [_endpoint(url, "bundle endpoint") for url in urls]
    knowledge = (bundle.get("descriptor") or {}).get("knowledgeSource") if type(bundle.get("descriptor")) is dict else None
    _require(type(knowledge) is dict and knowledge.get("protocol_version") == 2
             and knowledge.get("compartment_mode") == "dynamic-opaque", "descriptor must be v2 dynamic-opaque")
    if schema == REGISTRATION_SCHEMA_V2:
        info = parse_certificate(bundle.get("certificatePem"), now=now)
        _require(info["sha256"] == bundle["certificateSha256"], "certificatePem does not match certificateSha256")
        for host in hosts:
            _require(host in info["names"], "the certificate does not name the endpoint host " + host)
    return bundle


def _ed25519_pem(jwk, what):
    _require(type(jwk) is dict and set(jwk) <= set(RETURN_JWK_MEMBERS), what + ": only public JWK members allowed")
    _require(jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519", what + ": Ed25519 OKP key required")
    x = jwk.get("x")
    _require(type(x) is str and re.fullmatch(r"[A-Za-z0-9_-]{43}", x), what + ".x")
    raw = base64.urlsafe_b64decode(x + "=")
    key = ed25519.Ed25519PublicKey.from_public_bytes(raw)
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def validate_return_bundle(bundle, expected_certificate_sha256):
    """The core's return bundle (rh.knowledge-source.return/1): public material only. The lifecycle key must be there
    (the core root act ran) and the certificate must be the one this installer issued."""
    _require(type(bundle) is dict and set(bundle) == set(RETURN_FIELDS), "return bundle fields")
    _require(bundle["schema"] == RETURN_SCHEMA, "return bundle schema")
    try:
        service_id = str(uuid.UUID(bundle["serviceId"]))
    except (TypeError, ValueError, AttributeError):
        raise InstallerRefused("return bundle serviceId") from None
    _require(bundle["serviceId"] == service_id and bundle["audience"] == service_id, "return bundle audience")
    issuer = bundle["issuer"]
    _require(type(issuer) is str and 0 < len(issuer) <= 256 and not any(c.isspace() for c in issuer), "issuer")
    _require(bundle["certificateSha256"] == expected_certificate_sha256,
             "the return bundle names another certificate than this installer issued")
    reference = bundle["credentialReference"]
    _require(reference is None or (type(reference) is str and reference.startswith(CREDENTIAL_REFERENCE_PREFIX)
                                   and len(reference) > len(CREDENTIAL_REFERENCE_PREFIX)), "credentialReference")
    keys = bundle["assertionKeys"]
    _require(type(keys) is dict and set(keys) == {"keys"} and type(keys["keys"]) is list and 1 <= len(keys["keys"]) <= 32,
             "the core has no assertion keys configured")
    assertion = {}
    for index, jwk in enumerate(keys["keys"]):
        kid = jwk.get("kid") if type(jwk) is dict else None
        _require(type(kid) is str and KID.fullmatch(kid) and kid not in assertion, "assertion key %d kid" % index)
        assertion[kid] = _ed25519_pem(jwk, "assertionKeys[%d]" % index)
    lifecycle = bundle["lifecycleKey"]
    _require(type(lifecycle) is dict and set(lifecycle) == {"kid", "jwk"},
             "no lifecycle key: run `sudo ./setup.sh --with-knowledge-exporter --service %s` on the core first"
             % service_id)
    _require(type(lifecycle["kid"]) is str and KID.fullmatch(lifecycle["kid"]), "lifecycle kid")
    _require(lifecycle["jwk"].get("kid", lifecycle["kid"]) == lifecycle["kid"] if type(lifecycle["jwk"]) is dict else False,
             "lifecycle kid mismatch")
    return {"service_id": service_id, "issuer": issuer, "credential_reference": reference, "assertion": assertion,
            "lifecycle_kid": lifecycle["kid"], "lifecycle_pem": _ed25519_pem(lifecycle["jwk"], "lifecycleKey")}


def read_lifecycle_snapshot(raw, lifecycle_kid, lifecycle_pem, issuer, audience):
    """Verify the core exporter's current snapshot with the lifecycle key; return its source_config_version and
    lifetime (exp - iat). Both are what the core wrote, never a default."""
    from .lifecycle import verify_snapshot  # noqa: PLC0415 - needs the signing stack only here
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_SNAPSHOT_BYTES, "lifecycle snapshot missing or too large")
    try:
        body = raw.strip().split(b".")[1]
        claims = json.loads(base64.urlsafe_b64decode(body + b"=" * (-len(body) % 4)))
        version = claims["source_config_version"]
        _require(type(version) is str, "source_config_version")
        key = serialization.load_pem_public_key(lifecycle_pem)
        payload, _digest = verify_snapshot(raw, {lifecycle_kid: key}, issuer, audience, version)
    except InstallerRefused:
        raise
    except Exception:
        raise InstallerRefused("the lifecycle snapshot does not verify with the return bundle's lifecycle key, issuer "
                               "and audience, or it has expired") from None
    from .foundation.postgres.lifecycle import config_revision  # noqa: PLC0415
    try:
        config_revision(version)
    except ValueError:
        raise InstallerRefused("source_config_version has a shape the login binding refuses") from None
    return {"config_version": version, "lifetime": payload["exp"] - payload["iat"]}


# ---------------------------------------------------------------------------------------------------- air-gapped (B8, B10)

def verify_airgap_bundle(bundle_dir, arch=SUPPORTED_ARCH, *, with_codemap=False):
    """The prepared assets of an air-gapped install: manifest.json lists every file with its sha256; every path is a
    clean relative path to a regular file reached through no symbolic link, and every digest matches. The manifest
    is not signed (no publisher-trust rule exists yet), so it pins nothing on its own: the clock helper's digest
    still comes out of band."""
    if with_codemap:
        _require(arch == SUPPORTED_ARCH, "codemap air-gapped install supports %s only (refused %r)" % (SUPPORTED_ARCH, arch))
    root = real_root(bundle_dir, "air-gapped bundle")
    manifest = parse_json(read_regular(str(root / "manifest.json"), MAX_JSON_BYTES), "manifest.json")
    _require(type(manifest) is dict and set(manifest) == {"schema", "arch", "files"}, "manifest keys")
    _require(manifest["schema"] == AIRGAP_SCHEMA, "manifest schema")
    _require(manifest["arch"] == arch, "manifest architecture %r, host %r" % (manifest["arch"], arch))
    files = manifest["files"]
    _require(type(files) is dict and files, "manifest files")
    for rel, digest in sorted(files.items()):
        parts = _clean_relative(rel)
        _require(type(digest) is str and HEX64.fullmatch(digest), "manifest digest for " + rel)
        target = _walk(root, parts)
        _require(sha256_file(str(target), 8 << 30) == digest, "sha256 mismatch: " + rel)
    required_files = AIRGAP_IMAGES + ("bin/clock_probe",)
    if with_codemap:
        required_files = required_files + CODEMAP_AIRGAP_IMAGES
    for required in required_files:
        _require(required in files, "air-gapped bundle lacks " + required)
    return {rel: str(root / rel) for rel in files}


# ---------------------------------------------------------------------------------------------------- rendering

def render_overlay(estate, state):
    """docker-compose.relaybrain.yml (D1 §3): JSON, which compose reads as YAML. Secrets by path only."""
    est = str(estate)
    user = "%d:%d" % (state["puid"], state["pgid"])
    tag = state["image_tag"]
    hardening = {"read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"], "user": user}
    def bind(source, target, read_only=True):
        return {"type": "bind", "source": source, "target": target, "read_only": read_only,
                "bind": {"create_host_path": False}}
    # Each service gets exactly the secret files its configuration names, one bind each, never the secrets directory.
    def secret_files(names):
        return [bind(est + "/secrets/" + name, est + "/secrets/" + name) for name in names]
    shared = [bind(est + "/public", est + "/public"), bind(est + "/postgres/ca-public", est + "/postgres/ca-public")]
    lifecycle_volume = [{"type": "volume", "source": "relayhall-lifecycle", "target": LIFECYCLE_MOUNT,
                         "read_only": True}] if state.get("lifecycle_volume") else []
    # nocopy: Docker copies an image's directory (its owner and mode included) into an EMPTY named volume at every
    # mount; the digest image's root-owned /run/relaybrain-digest would undo the owner init gave the socket volume
    # (prepare_volumes), and the supervisor would refuse to start (found by the real-container drill).
    data_vol = {"type": "volume", "source": DATA_VOLUME, "target": DATA_MOUNT, "read_only": False,
                "volume": {"nocopy": True}}
    digest_sock_vol = {"type": "volume", "source": DIGEST_SOCK_VOLUME, "target": DIGEST_SOCKET_DIR, "read_only": False,
                       "volume": {"nocopy": True}}
    digest_vols = [digest_sock_vol]
    if (state.get("digester") or {}).get("mode") == "pinned":
        digest_vols.append(bind(est + "/digester-models", "/opt/relaybrain/digester-models", True))
    cm_on = codemap_enabled(state)
    codemap_guardian_vol = {"type": "volume", "source": CODEMAP_GUARDIAN_VOLUME, "target": CODEMAP_GUARDIAN_SOCKET_DIR,
                            "read_only": False, "volume": {"nocopy": True}}
    api_extra_vols = [codemap_guardian_vol] if cm_on else []
    tmp = ["/tmp:rw,noexec,nosuid,size=16m,uid=%d,gid=%d,mode=0700" % (state["puid"], state["pgid"])]
    embedder_enabled = ((state.get("embedder") or {}).get("mode") == "pinned"
                        and (state.get("embedder") or {}).get("parity") == "passed")
    api_secrets = API_SECRET_FILES if state.get("read_only") else API_SECRET_FILES + ("governor.pw", "governor.conninfo", "governor_reader.conninfo")
    if embedder_enabled:
        api_secrets = api_secrets + (EMBEDDER_SECRET_FILE,)
    if cm_on:
        api_secrets = api_secrets + (CODEMAP_HMAC_SECRET_FILE,)
    ingest_secrets = INGEST_SECRET_FILES + ((EMBEDDER_SECRET_FILE,) if embedder_enabled else ())
    services = {
        PG_SERVICE: dict(hardening, **{
            "image": state["images"]["pg"], "pull_policy": "never", "restart": "unless-stopped",
            "command": ["postgres", "-c", "config_file=/etc/relaybrain-pg/postgresql.conf",
                        "-c", "hba_file=/etc/relaybrain-pg/pg_hba.conf"],
            "environment": {"POSTGRES_DB": DATABASE, "POSTGRES_USER": SUPERUSER,
                            "POSTGRES_PASSWORD_FILE": "/run/secrets/pg_superuser_password",
                            "POSTGRES_INITDB_ARGS": "--auth-host=scram-sha-256 --auth-local=scram-sha-256 --data-checksums",
                            "PGDATA": "/var/lib/postgresql/data/pgdata"},
            "secrets": ["pg_superuser_password"],
            "volumes": [bind(est + "/pgdata", "/var/lib/postgresql/data", False),
                        bind(est + "/postgres/conf", "/etc/relaybrain-pg"),
                        bind(est + "/postgres/tls", "/run/relaybrain-pg-tls"),
                        bind(est + "/postgres/passwd", "/etc/passwd")],
            "tmpfs": ["/tmp:rw,noexec,nosuid,size=64m,uid=%d,gid=%d,mode=0700" % (state["puid"], state["pgid"]),
                      "/var/run/postgresql:rw,noexec,nosuid,size=8m,uid=%d,gid=%d,mode=0700" % (state["puid"], state["pgid"])],
            "networks": {INTERNAL_NETWORK: {"ipv4_address": state["pg_address"]}},
            "healthcheck": {"test": ["CMD", "pg_isready", "-U", SUPERUSER, "-d", DATABASE, "-h", "127.0.0.1"],
                            "interval": "5s", "timeout": "3s", "retries": 30, "start_period": "20s"},
            "mem_limit": "1g", "cpus": 1, "pids_limit": 256, "stop_grace_period": "30s"}),
        API_SERVICE: dict(hardening, **{
            "image": "relaybrain-api:" + tag, "pull_policy": "never", "restart": "on-failure",
            "environment": {"PGSSLCERT": "/nonexistent/postgresql.crt", "PGSSLKEY": "/nonexistent/postgresql.key"},
            "volumes": [bind(est + "/config/api.json", "/run/relaybrain/config.json"), *shared,
                        *secret_files(api_secrets),
                        data_vol, digest_sock_vol, bind(CLOCKD_SOCKET_DIR, CLOCKD_SOCKET_DIR), *api_extra_vols, *lifecycle_volume],
            "tmpfs": tmp, "networks": [INTERNAL_NETWORK], "mem_limit": "512m", "cpus": 1, "pids_limit": 128,
            "ulimits": {"nofile": 4096}}),
        INGEST_SERVICE: dict(hardening, **{
            "image": "relaybrain-ingest:" + tag, "pull_policy": "never", "restart": "on-failure",
            "environment": {"PGSSLCERT": "/nonexistent/postgresql.crt", "PGSSLKEY": "/nonexistent/postgresql.key"},
            "volumes": [bind(est + "/config/ingest.json", "/run/relaybrain/config.json"), *shared,
                        *secret_files(ingest_secrets), data_vol, digest_sock_vol],
            "tmpfs": tmp, "networks": [INTERNAL_NETWORK], "mem_limit": "512m", "cpus": 1, "pids_limit": 128,
            "ulimits": {"nofile": 2048}}),
        DIGEST_SERVICE: {
            "image": "relaybrain-digest:" + tag, "pull_policy": "never", "restart": "on-failure",
            "user": DIGEST_USER, "read_only": True, "cap_drop": ["ALL"], "cap_add": ["SETUID", "SETGID"],
            "security_opt": ["no-new-privileges:true"], "network_mode": "none", "ipc": "none", "init": True,
            # Exactly the DD-3 overlay's service (bound by a test): the slot layout relaybrain.digester.main reads, and
            # no slot uid may be the core's PUID or the CAS files' owner (both the PUID here; the supervisor refuses).
            "environment": {"DIGEST_UID_BASE": str(DIGEST_UID_BASE), "RB_DIGEST_PROBE_SLOTS": "2",
                            "RB_DIGEST_DIGEST_SLOTS": str(DIGEST_SLOTS - 2),
                            "RB_DIGEST_FORBIDDEN_UIDS": "%d,%d" % (state["puid"], state["puid"])},
            "volumes": digest_vols,
            # Workers write only in their own slot tmpfs (TMPDIR and HOME are the slot directory).
            "tmpfs": ["/work/%d:rw,noexec,nosuid,nodev,size=256m,mode=0700,uid=%d,gid=%d"
                      % (slot, DIGEST_UID_BASE + slot, DIGEST_UID_BASE + slot) for slot in range(DIGEST_SLOTS)],
            "mem_limit": "2688m", "pids_limit": 128},
        LIFECYCLE_SERVICE: dict(hardening, **{
            "image": "relaybrain-lifecycle:" + tag, "pull_policy": "never", "restart": "on-failure",
            "environment": {"PGSSLCERT": "/nonexistent/postgresql.crt", "PGSSLKEY": "/nonexistent/postgresql.key"},
            "volumes": [bind(est + "/config/lifecycle.json", "/run/relaybrain/config.json"), *shared,
                        *secret_files(LIFECYCLE_SECRET_FILES), *lifecycle_volume, *api_extra_vols],
            "tmpfs": tmp, "networks": [INTERNAL_NETWORK], "mem_limit": "256m", "cpus": 0.5, "pids_limit": 64,
            "ulimits": {"nofile": 1024}}),
        GATEWAY_SERVICE: dict(hardening, **{
            "image": state["images"]["gateway"], "pull_policy": "never", "restart": "unless-stopped",
            "volumes": [bind(est + "/gateway/nginx.conf", "/etc/nginx/conf.d/default.conf"),
                        bind(est + "/tls/gateway.pem", "/run/relaybrain-gateway/server.pem"),
                        bind(est + "/tls/gateway-key.pem", "/run/relaybrain-gateway/server-key.pem")],
            # Writable by the PUID: nginx makes its temp directories under /var/cache/nginx at start (the drill
            # found a root-owned tmpfs refused with EACCES).
            "tmpfs": [t % (state["puid"], state["pgid"]) for t in (
                "/tmp:rw,noexec,nosuid,size=16m,uid=%d,gid=%d,mode=0700",
                "/var/cache/nginx:rw,noexec,nosuid,size=16m,uid=%d,gid=%d,mode=0700",
                "/var/run:rw,noexec,nosuid,size=4m,uid=%d,gid=%d,mode=0700")],
            "networks": [INTERNAL_NETWORK, "core"], "mem_limit": "128m", "cpus": 0.5, "pids_limit": 64}),
    }
    if (state.get("embedder") or {}).get("mode") == "pinned":
        emb = state["embedder"]
        emb_weights = emb["weights"]
        accel = emb.get("accelerator", "cpu")
        emb_threads = emb.get("threads", EMBEDDER_DEFAULT_THREADS)
        emb_gpu_dev = emb.get("gpu_device") or "0"
        emb_gpu_layers = emb.get("gpu_layers")
        emb_start_period = emb.get("start_period_seconds") or (75 if accel == "cuda" else 10)
        emb_mem = emb.get("memory") or ("4g" if accel == "cuda" else "2g")
        emb_cpus = emb_threads if ("threads" in emb or accel == "cuda") else 2
        emb_cmd = [
            "--model", "/models/model.gguf",
            "--embeddings",
            "--pooling", "cls",
            "--host", "0.0.0.0",
            "--port", str(EMBEDDER_PORT),
            "--ctx-size", "2048",
            "--batch-size", "2048",
            "--ubatch-size", "2048",
        ]
        if "threads" in emb or accel == "cuda":
            emb_cmd += ["--threads", str(emb_threads)]
        if accel == "cuda":
            emb_cmd += ["--n-gpu-layers", str(99 if emb_gpu_layers is None else emb_gpu_layers)]
        emb_cmd += [
            "--ssl-cert-file", "/run/relaybrain-embedder/server.pem",
            "--ssl-key-file", "/run/relaybrain-embedder/server-key.pem",
            "--api-key-file", "/run/relaybrain-embedder/api-key",
        ]
        emb_spec = {
            "image": emb.get("image") or (state.get("images") or {}).get("llamacpp", LLAMACPP_IMAGE),
            "pull_policy": "never",
            "restart": "on-failure",
            "command": emb_cmd,
            "volumes": [
                bind(emb_weights, "/models/model.gguf"),
                bind(est + "/" + EMBEDDER_CERT_FILE, "/run/relaybrain-embedder/server.pem"),
                bind(est + "/" + EMBEDDER_KEY_FILE, "/run/relaybrain-embedder/server-key.pem"),
                bind(est + "/secrets/" + EMBEDDER_SECRET_FILE, "/run/relaybrain-embedder/api-key"),
            ],
            "tmpfs": ["/tmp:rw,noexec,nosuid,size=64m,uid=%d,gid=%d,mode=0700" % (state["puid"], state["pgid"])],
            "networks": [INTERNAL_NETWORK],
            "healthcheck": {"test": ["CMD", "curl", "-sf", "--cacert", "/run/relaybrain-embedder/server.pem",
                                     "https://127.0.0.1:%d/health" % EMBEDDER_PORT],
                            "interval": "30s", "timeout": "5s", "retries": 3,
                            "start_period": "%ds" % emb_start_period},
            "mem_limit": emb_mem,
            "cpus": emb_cpus,
            "pids_limit": 64,
        }
        if accel == "cuda":
            dev_req = {"driver": "nvidia", "capabilities": ["gpu"]}
            if emb_gpu_dev == "all":
                dev_req["count"] = "all"
            else:
                dev_req["device_ids"] = [d for d in emb_gpu_dev.split(",") if d]
            emb_spec["deploy"] = {"resources": {"reservations": {"devices": [dev_req]}}}
        services[EMBEDDER_SERVICE] = dict(hardening, **emb_spec)
    volumes = {DATA_VOLUME: {}, DIGEST_SOCK_VOLUME: {}}
    if cm_on:
        cm_cfg = state["codemap"]
        cm_tag = cm_cfg.get("image_tag") or tag
        codemap_sock_vol = {"type": "volume", "source": CODEMAP_SOCK_VOLUME, "target": CODEMAP_WORKER_SOCKET_DIR,
                            "read_only": False, "volume": {"nocopy": True}}
        codemap_mirrors_vol = {"type": "volume", "source": CODEMAP_MIRRORS_VOLUME, "target": CODEMAP_MIRRORS_MOUNT,
                               "read_only": False, "volume": {"nocopy": True}}
        codemap_qdrant_vol = {"type": "volume", "source": CODEMAP_QDRANT_VOLUME, "target": CODEMAP_QDRANT_MOUNT,
                              "read_only": False, "volume": {"nocopy": True}}
        services[CODEMAP_QDRANT_SERVICE] = dict(hardening, **{
            "image": (state.get("images") or {}).get("codemap_qdrant", CODEMAP_QDRANT_IMAGE),
            "pull_policy": "never",
            "restart": "unless-stopped",
            "volumes": [codemap_qdrant_vol],
            "tmpfs": tmp,
            "networks": [INTERNAL_NETWORK],
            "ulimits": {"nofile": {"soft": CODEMAP_QDRANT_NOFILE, "hard": CODEMAP_QDRANT_NOFILE}},
            "mem_limit": "1g",
            "pids_limit": 128,
        })
        services[CODEMAP_SERVICE] = dict(hardening, **{
            "image": "relaybrain-codemap-service:" + cm_tag,
            "pull_policy": "never",
            "restart": "on-failure",
            "command": ["codemap-service", "--config", "/run/relaybrain-codemap/config.json"],
            "environment": {
                "CODEMAP_ENABLED": "true",
                "CODEMAP_ALLOWED_HOSTS": cm_cfg.get("allowed_hosts", ""),
                "CODEMAP_WORKER_SOCKET": CODEMAP_WORKER_SOCKET_DIR + "/codemap-worker.sock",
                "CODEMAP_GUARDIAN_SOCKET": CODEMAP_GUARDIAN_SOCKET_DIR + "/codemap-guardian.sock",
                "CODEMAP_QDRANT_URL": "http://%s:%d" % (CODEMAP_QDRANT_SERVICE, CODEMAP_QDRANT_PORT),
                "CODEMAP_DB_PASSWORD_FILE": est + "/secrets/codemap.pw",
                "CODEMAP_GUARDIAN_HMAC_SECRET_FILE": est + "/secrets/" + CODEMAP_HMAC_SECRET_FILE,
                "CODEMAP_ALLOWED_PEER_UIDS": str(state["puid"]),
                "CODEMAP_DEPLOYMENT_ID": str(state.get("deployment_id") or ""),
                "PGSSLCERT": "/nonexistent/postgresql.crt",
                "PGSSLKEY": "/nonexistent/postgresql.key",
            },
            "volumes": [
                bind(est + "/config/codemap.json", "/run/relaybrain-codemap/config.json"),
                *shared,
                *secret_files(CODEMAP_SECRET_FILES),
                data_vol,
                codemap_sock_vol,
                codemap_guardian_vol,
                codemap_mirrors_vol,
                bind(est + "/" + CODEMAP_FORGE_CREDS_DIR, CODEMAP_FORGE_CREDS_MOUNT, True),
            ],
            "tmpfs": tmp,
            "networks": [INTERNAL_NETWORK],
            "mem_limit": "1g",
            "pids_limit": 128,
        })
        services[CODEMAP_WORKER_SERVICE] = {
            "image": "relaybrain-codemap-worker:" + cm_tag,
            "pull_policy": "never",
            "restart": "on-failure",
            "user": CODEMAP_SUPERVISOR_USER,
            "init": True,
            "network_mode": "none",
            "ipc": "none",
            "read_only": True,
            "security_opt": ["no-new-privileges:true"],
            "cap_drop": ["ALL"],
            "cap_add": ["SETUID", "SETGID"],
            "pids_limit": 192,
            "mem_limit": "3072m",
            "environment": {
                "CODEMAP_UID_BASE": str(CODEMAP_UID_BASE),
                "CODEMAP_EXTRACT_SLOTS": str(CODEMAP_EXTRACT_SLOTS),
                "CODEMAP_FORBIDDEN_UIDS": codemap_forbidden_uids(state["puid"]),
                "CODEMAP_WORKER_SOCKET": CODEMAP_WORKER_SOCKET_DIR + "/codemap-worker.sock",
                "CODEMAP_WORK_ROOT": "/work",
            },
            "tmpfs": [
                "/work/0:rw,noexec,nosuid,nodev,size=512m,mode=0700,uid=%d,gid=%d"
                % (CODEMAP_UID_BASE, CODEMAP_UID_BASE)
            ],
            "volumes": [codemap_sock_vol],
        }
        volumes[CODEMAP_SOCK_VOLUME] = {}
        volumes[CODEMAP_GUARDIAN_VOLUME] = {}
        volumes[CODEMAP_MIRRORS_VOLUME] = {}
        volumes[CODEMAP_QDRANT_VOLUME] = {}
    if state.get("lifecycle_volume"):
        volumes["relayhall-lifecycle"] = {"external": True, "name": state["lifecycle_volume"]}
    doc = {
        "services": services,
        "secrets": {"pg_superuser_password": {"file": est + "/secrets/" + SUPERUSER_PASSWORD_FILE}},
        "networks": {INTERNAL_NETWORK: {"internal": True, "ipam": {"config": [{"subnet": state["subnet"]}]}},
                     "core": {"external": True, "name": state["core_network"]}},
        "volumes": volumes,
    }
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def render_digest_unit(estate, state):
    """Host-units systemd unit for relaybrain-digest (design sections 7.3 and 11): own user, PrivateNetwork=yes,
    ProtectProc=invisible, and InaccessiblePaths barring /var/lib/relaybrain and the estate's data/secret/config dirs."""
    est = str(estate)
    inaccessible = " ".join(["/var/lib/relaybrain"] + sorted({
        est + "/cas", est + "/staging", est + "/secrets", est + "/config", est + "/pgdata",
    } - {"/var/lib/relaybrain"}))
    lines = [
        "[Unit]",
        "Description=RelayBrain Document Digester Sandbox Supervisor",
        "After=network.target",
        "",
        "[Service]",
        "Type=simple",
        "User=relaybrain-digest",
        "Group=relaybrain-digest",
        "RuntimeDirectory=relaybrain-digest",
        "RuntimeDirectoryMode=0750",
        "PrivateNetwork=yes",
        "ProtectProc=invisible",
        "ProcSubset=pid",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=CAP_SETUID CAP_SETGID",
        "AmbientCapabilities=CAP_SETUID CAP_SETGID",
        "InaccessiblePaths=" + inaccessible,
        "ExecStart=%s/bin/python -I -m relaybrain.digester --socket %s/digester.sock" % (state["venv"], DIGEST_SOCKET_DIR),
        "Restart=on-failure",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ]
    return "\n".join(lines).encode("utf-8")


def render_lifecycle_unit(source_dir, state, snapshot_file):
    """Render host-units relaybrain-pg-lifecycle.service, adding AF_UNIX/ReadWritePaths when CodeMap is enabled."""
    replacements = {"RELAYBRAIN_DEV_PG_SERVICE_USER": str(state["puid"]),
                    "RELAYBRAIN_DEV_PG_SERVICE_GROUP": str(state["pgid"]),
                    "RELAYBRAIN_DEV_PG_VENV": state["venv"],
                    "RELAYBRAIN_DEV_PG_ESTATE": state["estate_root"],
                    "RELAYBRAIN_DEV_LIFECYCLE_OUTPUT": os.path.dirname(snapshot_file)}
    unit = render_unit(source_dir, "relaybrain-pg-lifecycle.service", replacements)
    if codemap_enabled(state):
        text = unit.decode("utf-8")
        text = text.replace("ReadWritePaths=", "ReadWritePaths=" + CODEMAP_GUARDIAN_SOCKET_DIR, 1)
        text = text.replace("RestrictAddressFamilies=AF_INET AF_INET6", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", 1)
        unit = text.encode("utf-8")
    return unit


def render_codemap_service_unit(estate, state):
    """Host-units systemd unit for relaybrain-codemap-service (--with-codemap extension, Q3=A)."""
    est = str(estate)
    cm = state.get("codemap") or {}
    qdrant_url = cm.get("qdrant_url") or ("http://127.0.0.1:%d" % CODEMAP_QDRANT_PORT)
    user = state.get("service_user") or str(state["puid"])
    group = str(state["pgid"])
    lines = [
        "[Unit]",
        "Description=RelayBrain CodeMap Service (--with-codemap extension)",
        "After=network-online.target " + CODEMAP_WORKER_UNIT,
        "Requires=" + CODEMAP_WORKER_UNIT,
        "",
        "[Service]",
        "Type=simple",
        "User=" + user,
        "Group=" + group,
        "SupplementaryGroups=" + CODEMAP_WORKER_ACCOUNT,
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "PrivateTmp=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "InaccessiblePaths=%s/pgdata" % est,
        "RuntimeDirectory=relaybrain-codemap",
        "RuntimeDirectoryMode=0750",
        "ReadWritePaths=%s/codemap-mirrors %s %s" % (est, CODEMAP_GUARDIAN_SOCKET_DIR, CODEMAP_WORKER_SOCKET_DIR),
        "ReadOnlyPaths=%s/%s %s/secrets/codemap.pw %s/secrets/%s %s/config/codemap.json %s/public" % (
            est, CODEMAP_FORGE_CREDS_DIR, est, est, CODEMAP_HMAC_SECRET_FILE, est, est),
        "Environment=PGSSLCERT=/nonexistent/postgresql.crt",
        "Environment=PGSSLKEY=/nonexistent/postgresql.key",
        "Environment=CODEMAP_ENABLED=true",
        "Environment=CODEMAP_ALLOWED_HOSTS=" + cm.get("allowed_hosts", ""),
        "Environment=CODEMAP_WORKER_SOCKET=" + CODEMAP_WORKER_SOCKET_DIR + "/codemap-worker.sock",
        "Environment=CODEMAP_GUARDIAN_SOCKET=" + CODEMAP_GUARDIAN_SOCKET_DIR + "/codemap-guardian.sock",
        "Environment=CODEMAP_QDRANT_URL=" + qdrant_url,
        "Environment=CODEMAP_DB_PASSWORD_FILE=%s/secrets/codemap.pw" % est,
        "Environment=CODEMAP_GUARDIAN_HMAC_SECRET_FILE=%s/secrets/%s" % (est, CODEMAP_HMAC_SECRET_FILE),
        "Environment=CODEMAP_ALLOWED_PEER_UIDS=%s" % str(state["puid"]),
        "Environment=CODEMAP_DEPLOYMENT_ID=%s" % str(state.get("deployment_id") or ""),
        "ExecStart=%s/bin/codemap-service --config %s/config/codemap.json" % (state["venv"], est),
        "Restart=on-failure",
        "RestartSec=2s",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ]
    return "\n".join(lines).encode("utf-8")


def render_codemap_worker_unit(estate, state):
    """Host-units systemd unit for relaybrain-codemap-worker (DD 7.3 parity, CODEMAP_UID_BASE=64200)."""
    est = str(estate)
    inaccessible = " ".join(["-/var/lib/relaybrain", "-/etc/relaybrain", "-/etc/relaybrain-codemap", "-/run/secrets"] + sorted({
        est + "/pgdata", est + "/cas", est + "/staging", est + "/secrets", est + "/config",
        est + "/" + CODEMAP_FORGE_CREDS_DIR, est + "/codemap-mirrors",
    }))
    lines = [
        "[Unit]",
        "Description=RelayBrain CodeMap Worker Supervisor (DD 7.3 sandbox)",
        "After=network.target",
        "",
        "[Service]",
        "Type=simple",
        "User=" + CODEMAP_WORKER_ACCOUNT,
        "Group=" + CODEMAP_WORKER_ACCOUNT,
        "CapabilityBoundingSet=",
        "NoNewPrivileges=yes",
        "PrivateNetwork=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "PrivateIPC=yes",
        "PrivateTmp=yes",
        "ProtectProc=invisible",
        "ProcSubset=pid",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "LockPersonality=yes",
        "SystemCallArchitectures=native",
        "InaccessiblePaths=" + inaccessible,
        "RuntimeDirectory=relaybrain-codemap-worker",
        "RuntimeDirectoryMode=0711",
        "TemporaryFileSystem=/var/lib/relaybrain-codemap-work:mode=0755,size=512m",
        "ExecStartPre=+/usr/bin/install -d -m 0700 -o %s -g %s /var/lib/relaybrain-codemap-work/0" % (CODEMAP_WORKER_ACCOUNT, CODEMAP_WORKER_ACCOUNT),
        "Delegate=yes",
        "Environment=CODEMAP_UID_BASE=%d" % CODEMAP_UID_BASE,
        "Environment=CODEMAP_EXTRACT_SLOTS=%d" % CODEMAP_EXTRACT_SLOTS,
        "Environment=CODEMAP_WORKER_SOCKET=%s/codemap-worker.sock" % CODEMAP_WORKER_SOCKET_DIR,
        "Environment=CODEMAP_WORK_ROOT=/var/lib/relaybrain-codemap-work",
        "Environment=CODEMAP_FORBIDDEN_UIDS=" + codemap_forbidden_uids(state["puid"]),
        "ExecStart=%s/bin/codemap-worker" % state["venv"],
        "Restart=on-failure",
        "RestartSec=2s",
        "KillMode=control-group",
        "TimeoutStopSec=15s",
        "MemoryMax=3072M",
        "TasksMax=192",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ]
    return "\n".join(lines).encode("utf-8")


def render_gateway_conf(upstream=API_SERVICE, listen_port=GATEWAY_PORT, *, with_codemap=False):
    """TLS reverse proxy for RelayBrain knowledge, notes, stats, write and document doors (E1120); everything else is 404.

    The upstream is a variable, resolved per request through Docker's embedded resolver when it is a name: the
    gateway starts at step 5, before the API exists (step 6a), and nginx refuses to start on an upstream name it cannot
    resolve at load (found by the clean-machine drill)."""
    def location(path, method, read_timeout, *, max_body=None, body_timeout=None, send_timeout="5s", request_buffering=None):
        extra = ""
        if max_body is not None:
            extra += "    client_max_body_size %s;\n" % max_body
        if body_timeout is not None:
            extra += "    client_body_timeout %s;\n" % body_timeout
        if request_buffering is not None:
            extra += "    proxy_request_buffering %s;\n" % request_buffering
        return ("  location = %s {\n    limit_except %s { deny all; }\n%s"
                "    proxy_pass http://$relaybrain_api:%d%s;\n    proxy_connect_timeout 2s;\n    proxy_read_timeout %s;\n"
                "    proxy_send_timeout %s;\n    proxy_buffering off;\n  }\n"
                % (path, method, extra, API_PORT, path, read_timeout, send_timeout))
    try:
        ipaddress.ip_address(upstream)
        resolver = ""
    except ValueError:
        resolver = "  resolver 127.0.0.11 valid=10s ipv6=off;\n  resolver_timeout 2s;\n"
    routes = (
        location("/knowledge/search", "POST", "9s")
        + location("/knowledge/explain", "POST", "9s")
        + location("/knowledge/get", "POST", "9s")
        + location("/knowledge/stats", "POST", "9s")
        + location("/knowledge/notes/list", "POST", "9s")
        + location("/knowledge/notes/links", "POST", "9s")
        + location("/knowledge/notes/backlinks", "POST", "9s")
        + location("/knowledge/notes/neighbourhood", "POST", "9s")
        + location("/knowledge/notes/edges", "POST", "9s")
        + location("/knowledge/document/status", "POST", "9s")
        + location("/knowledge/documents/resolve", "POST", "9s")
        + location("/knowledge/write/propose", "POST", "15s", max_body="1m", body_timeout="15s", send_timeout="15s")
        + location("/knowledge/write/preview", "POST", "15s", max_body="1m", body_timeout="15s", send_timeout="15s")
        + location("/knowledge/write/commit", "POST", "15s", max_body="1m", body_timeout="15s", send_timeout="15s")
        + location("/knowledge/write/document/propose", "PUT", "30s", max_body="17m", body_timeout="60s",
                   send_timeout="30s", request_buffering="off")
        + location("/knowledge/write/media/propose", "PUT", "900s", max_body="257m", body_timeout="900s",
                   send_timeout="900s", request_buffering="off")
        + (
            location("/knowledge/codemap/status", "POST", "9s")
            + location("/knowledge/codemap/search", "POST", "9s")
            + location("/knowledge/codemap/neighborhood", "POST", "9s")
            + location("/knowledge/codemap/path", "POST", "9s")
            + location("/knowledge/codemap/file", "POST", "9s")
            + location("/knowledge/codemap/discover", "POST", "15s")
            + location("/knowledge/codemap/rebuild", "POST", "9s")
            + location("/knowledge/codemap/sync-summary", "POST", "9s")
            if with_codemap else ""
        )
        + location("/healthz", "GET", "3s")
    )
    return ("server {\n  listen %d ssl;\n  ssl_certificate /run/relaybrain-gateway/server.pem;\n"
            "  ssl_certificate_key /run/relaybrain-gateway/server-key.pem;\n  ssl_protocols TLSv1.2 TLSv1.3;\n"
            "  client_max_body_size 64k;\n  client_body_timeout 5s;\n" % listen_port + resolver
            + "  set $relaybrain_api %s;\n" % upstream
            + routes + "  location / { return 404; }\n}\n").encode("ascii")


def render_unit(source, template_asset, replacements):
    text = asset_bytes(source, template_asset).decode("utf-8")
    for token, value in replacements.items():
        _require(token in text, "unit template lacks " + token)
        _require(re.fullmatch(r"[A-Za-z0-9_./:@-]+", value) is not None, "unit value %r" % (value,))
        text = text.replace(token, value)
    return text.encode("utf-8")


# ---------------------------------------------------------------------------------------------------- operations (B3)

class Operations:
    """Every operational step, as exact commands through one runner."""

    def __init__(self, estate, state, runner, *, systemd_dir="/etc/systemd/system", output=sys.stdout):
        self.estate = estate
        self.state = state
        self.run = runner
        self.systemd_dir = systemd_dir
        self.output = output

    # compose ------------------------------------------------------------------------------------------------
    def compose(self, *args, **kwargs):
        argv = ["docker", "compose", "--project-name", self.state["core_project"], "--file",
                str(self.estate.root / OVERLAY_FILE), *args]
        return self.run(argv, **kwargs)

    def owner(self):
        return (self.state["puid"], self.state["pgid"])

    def secret_volume(self, *names):
        """`--volume` arguments that mount these secret files (read-only, same path) into ONE `compose run`."""
        argv = []
        for name in names:
            path = str(self.estate.root / "secrets" / name)
            argv += ["--volume", path + ":" + path + ":ro"]
        return argv

    def asset(self, name):
        return asset_bytes(self.state["source_dir"], name)

    # images ---------------------------------------------------------------------------------------------------
    def image_id(self, ref):
        """The local image id `ref` resolves to (a digest reference resolves only to that content)."""
        value = self.run(["docker", "image", "inspect", "--format", "{{.Id}}", ref], timeout=60).decode().strip()
        _require(re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None, "image %s did not resolve to an id" % ref)
        return value

    def pull_pinned(self, ref):
        """Pulled by repository digest; the overlay then names the local id the digest resolved to."""
        _require("@sha256:" in ref, "image %s is not pinned by digest" % ref)
        self.run(["docker", "pull", ref], timeout=1800)
        return self.image_id(ref)

    def build_images(self, source_dir):
        source = real_root(source_dir, "--source-dir")
        for name, rel, target in IMAGE_BUILDS:
            dockerfile = source / rel
            _require(dockerfile.is_file() and not dockerfile.is_symlink(), "--source-dir is not a RelayBrain source tree")
            self.run(["docker", "build", "--file", str(dockerfile), *(["--target", target] if target else []),
                      "--tag", name + ":" + self.state["image_tag"], str(source)], timeout=3600)

    def build_codemap_images(self, codemap_source_dir):
        source = Path(codemap_source_tree(codemap_source_dir))
        cm_tag = (self.state.get("codemap") or {}).get("image_tag") or self.state["image_tag"]
        for name, rel in CODEMAP_IMAGE_BUILDS:
            dockerfile = source / rel
            self.run(["docker", "build", "--file", str(dockerfile), "--tag", name + ":" + cm_tag, str(source)],
                     timeout=3600)

    def prepare_volumes(self):
        """solo-compose: owner and mode of the named volumes before any service uses them (prepare_volumes), in a
        one-off root run of the API image that mounts them and holds CAP_CHOWN only."""
        extra = ["--with-codemap"] if codemap_enabled(self.state) else []
        self.compose("run", "--rm", "--no-deps", "--user", "0:0", "--cap-add", "CHOWN", "--entrypoint", "python",
                     API_SERVICE, "-I", "-m", "relaybrain.installer", "prepare-volumes", "--owner",
                     "%d:%d" % self.owner(), *extra, timeout=600)

    def load_images(self, files, *, with_codemap=False):
        """docker load, then each pinned image is found by its content digest: a loaded image keeps its index digest
        as its id on the containerd image store, while the name@digest reference is not restored (found by the
        air-gapped drill). An image that is not exactly the pinned content does not resolve, and the install refuses."""
        images_to_load = AIRGAP_IMAGES + (CODEMAP_AIRGAP_IMAGES if with_codemap else ())
        for rel in images_to_load:
            self.run(["docker", "load", "--input", files[rel]], timeout=1800)
        ids = {}
        pinned = [("pg", PG_IMAGE), ("gateway", GATEWAY_IMAGE), ("llamacpp", LLAMACPP_IMAGE)]
        if with_codemap:
            pinned.append(("codemap_qdrant", CODEMAP_QDRANT_IMAGE))
        for key, ref in pinned:
            digest = ref.split("@", 1)[1]
            try:
                ids[key] = self.image_id(digest)
            except InstallerRefused:
                raise InstallerRefused("the loaded %s image is not the pinned content %s" % (key, digest)) from None
            _require(ids[key] == digest, "the loaded %s image is not the pinned content %s" % (key, digest))
        for name in (API_SERVICE, LIFECYCLE_SERVICE, INGEST_SERVICE, DIGEST_SERVICE):
            self.image_id(name + ":" + self.state["image_tag"])
        if with_codemap:
            cm_tag = (self.state.get("codemap") or {}).get("image_tag") or self.state["image_tag"]
            for name, _rel in CODEMAP_IMAGE_BUILDS:
                self.image_id(name + ":" + cm_tag)
        return ids

    # PostgreSQL ---------------------------------------------------------------------------------------------
    def start_pg(self):
        self.compose("up", "--detach", "--wait", "--wait-timeout", "180", PG_SERVICE, timeout=600)

    def superuser_sql(self, sql):
        """SQL on stdin to psql as the superuser over the container's Unix socket; the password is read inside the
        container from the mounted secret, never placed in an argument."""
        script = ('PGPASSWORD="$(cat /run/secrets/pg_superuser_password)" exec psql -X -q -v ON_ERROR_STOP=1 '
                  '--no-psqlrc -U %s -d %s -f -' % (SUPERUSER, DATABASE))
        return self.compose("exec", "-T", PG_SERVICE, "sh", "-c", script, input_bytes=sql, secret=True, timeout=600)

    def superuser_query(self, sql):
        script = ('PGPASSWORD="$(cat /run/secrets/pg_superuser_password)" exec psql -X -q -A -t -v ON_ERROR_STOP=1 '
                  '--no-psqlrc -U %s -d %s -f -' % (SUPERUSER, DATABASE))
        return self.compose("exec", "-T", PG_SERVICE, "sh", "-c", script, input_bytes=sql, secret=True,
                            timeout=60).decode().strip()

    def superuser_dump(self):
        """Custom-format pg_dump over the container's Unix socket; PGPASSWORD is read inside the container shell from
        the mounted secret, never placed in host argv."""
        script = ('PGPASSWORD="$(cat /run/secrets/pg_superuser_password)" exec pg_dump --no-password '
                  '--username %s --dbname %s --format=custom' % (SUPERUSER, DATABASE))
        return self.compose("exec", "-T", PG_SERVICE, "sh", "-c", script, secret=True, timeout=1800)

    def superuser_restore(self, dump_bytes):
        """Restore custom-format archive over the container's Unix socket preserving owners and grants; PGPASSWORD is
        read inside the container shell from the mounted secret, never placed in host argv."""
        script = ('PGPASSWORD="$(cat /run/secrets/pg_superuser_password)" exec pg_restore --no-password '
                  '--clean --if-exists --username %s --dbname %s' % (SUPERUSER, DATABASE))
        return self.compose("exec", "-T", PG_SERVICE, "sh", "-c", script, input_bytes=dump_bytes, secret=True,
                            timeout=1800)

    def prepare_restore_store_sql(self):
        """Ensure pgvector and all cluster roles exist (for a fresh pgdata/) and drop any existing rb_* schemas cleanly
        before pg_restore recreates them with their owners and grants."""
        roles_lit = ",".join("'" + r + "'" for r in store_roles(self.state))
        body = (
            "DO $r$ DECLARE r text; s text; BEGIN "
            "FOREACH r IN ARRAY ARRAY[" + roles_lit + "] LOOP "
            "IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=r) THEN "
            "EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS', r); "
            "END IF; END LOOP; "
            "EXECUTE format('GRANT CREATE ON DATABASE %I TO relaybrain_migration_owner', current_database()); "
            "FOR s IN SELECT nspname FROM pg_catalog.pg_namespace WHERE left(nspname, 3) = 'rb_' LOOP "
            "EXECUTE format('DROP SCHEMA IF EXISTS %I CASCADE', s); "
            "END LOOP; END $r$;\n"
        ).encode("ascii")
        return self.asset("target-roles/provision-vector.sql") + b"\n" + body

    def reapply_store_provisioning(self, *, apply_sql, sync_passwords=True):
        """Re-apply role attributes, SECURITY DEFINER owners (leaving rb_authority.lifecycle_apply owned by
        relaybrain_capability_owner per target-roles/provision.sql), STORE_PROVISIONING grants, passwords, and canary."""
        apply_sql(self.asset("target-roles/provision.sql"))
        for name in STORE_PROVISIONING:
            apply_sql(self.asset("target-roles/" + name))
        if codemap_enabled(self.state):
            apply_sql(self.asset("target-roles/" + CODEMAP_BASE_PROVISIONING))
            cm_src = (self.state.get("codemap") or {}).get("source_dir")
            if cm_src and os.path.isdir(cm_src):
                apply_sql(codemap_asset_bytes(cm_src, "provision_codemap"))
        if sync_passwords:
            apply_sql(self.password_sql(login_password_files(self.state)))
        apply_sql(self.asset("target-roles/canary.sql"))

    def provision_codemap_login(self):
        """The CodeMap half of the store that needs no CodeMap source tree: provision-codemap-base.sql (the
        relaybrain_codemap LOGIN role and its grants), its password file when absent, and its password."""
        self.superuser_sql(self.asset("target-roles/" + CODEMAP_BASE_PROVISIONING))
        for _role, filename in CODEMAP_LOGIN_PASSWORD_FILES:
            rel = "secrets/" + filename
            if not os.path.lexists(self.estate.path(rel)):
                self.estate.write(rel, (new_token() + "\n").encode("ascii"), 0o600,
                                  (self.state["puid"], self.state["pgid"]))
        self.superuser_sql(self.password_sql(CODEMAP_LOGIN_PASSWORD_FILES))

    def provision_codemap(self, codemap_source_dir):
        """Run provision-codemap-base.sql, CodeMap 0001_codemap_initial.sql (as relaybrain_migration_owner), and provision-codemap.sql."""
        self.provision_codemap_login()
        source = codemap_source_tree(codemap_source_dir)
        mig_sql = codemap_asset_bytes(source, "migration_0001")
        wrapped = (b"BEGIN;\nSET LOCAL ROLE relaybrain_migration_owner;\n" + mig_sql +
                   b"\nINSERT INTO rb_codemap.schema_migrations (version, name, sha256) VALUES "
                   b"(1, '0001_codemap_initial.sql', '" +
                   hashlib.sha256(mig_sql).hexdigest().encode("ascii") +
                   b"') ON CONFLICT (version) DO NOTHING;\nCOMMIT;\n")
        self.superuser_sql(wrapped)
        self.superuser_sql(codemap_asset_bytes(source, "provision_codemap"))

    def migration_conninfo(self):
        return ("host=%s hostaddr=%s port=5432 dbname=%s user=relaybrain_migration_owner sslmode=verify-full "
                "sslrootcert=%s/postgres/ca-public/ca.pem" % (PG_SERVICE, self.state["pg_address"], DATABASE,
                                                              self.estate.root))

    def migrate(self, command, target=None):
        args = [command, "--conninfo", self.migration_conninfo(), "--password-file",
                str(self.estate.root / "secrets" / "migration.pw")]
        if target is not None:
            args += ["--target", str(target)]
        if self.state["profile"] == "solo-compose":
            out = self.compose("run", "--rm", "--no-deps", *self.secret_volume("migration.pw"), "--entrypoint",
                               "relaybrain-pg-migrate", API_SERVICE, *args, timeout=1800)
        else:
            out = self.run([self.state["venv"] + "/bin/relaybrain-pg-migrate", *args], user=self.owner(), timeout=1800)
        result = parse_json(out.strip().splitlines()[-1] if out.strip() else b"{}", "migration runner output")
        _require(result.get("ok") is True, "migration runner %s did not succeed" % command)
        return result

    def password_sql(self, logins):
        lines = []
        for role, filename in logins:
            value = self.estate.read("secrets/" + filename).decode("ascii").strip()
            _require(TOKEN.fullmatch(value) is not None, "password file shape: " + filename)
            lines.append("ALTER ROLE %s PASSWORD '%s';" % (role, value))
        return ("\n".join(lines) + "\n").encode("ascii")

    def provision(self):
        """docs/migration-runner.md "Roles past migration 8", as the live operator build of the suites runs it."""
        role = "relaybrain_migration_owner"
        self.superuser_sql(self.asset("target-roles/provision-vector.sql"))
        self.superuser_sql((
            "DO $m$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='%s') THEN "
            "CREATE ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS; "
            "END IF; END $m$;\nGRANT CREATE ON DATABASE %s TO %s;\n"
            % (role, role, self.state.get("database", DATABASE), role)).encode("ascii"))
        self.superuser_sql(self.password_sql(LOGIN_PASSWORD_FILES[:1]))
        if self.migrate("status").get("version", 0) < 8:  # a re-run of init finds the store migrated already
            self.migrate("upgrade", 8)
        self.superuser_sql(self.asset("target-roles/provision.sql"))
        if self.migrate("status").get("version", 0) < 24:
            self.migrate("upgrade", 24)
        self.superuser_sql(
            b"ALTER FUNCTION rb_authority.lifecycle_apply(jsonb,text,text,integer) OWNER TO relaybrain_migration_owner;\n"
            b"ALTER FUNCTION rb_access.native_scope(uuid,uuid,text,text[],text,text) OWNER TO relaybrain_migration_owner;\n"
        )
        self.migrate("upgrade")
        self.superuser_sql(self.asset("target-roles/provision.sql"))
        for name in STORE_PROVISIONING:
            self.superuser_sql(self.asset("target-roles/" + name))
        self.superuser_sql(self.password_sql(LOGIN_PASSWORD_FILES))
        self.superuser_sql(self.asset("target-roles/canary.sql"))
        return self.migrate("verify")

    def require_fresh_store(self):
        """init (E823 Q6 d): the server init just started holds no RelayBrain schema, so no deployment and no chain."""
        found = self.superuser_query(b"SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspname LIKE 'rb\\_%';\n")
        _require(found == "0", "the PostgreSQL store already holds RelayBrain schemas (%s): a deployment and its "
                 "chain may exist. " % (found or "no answer") + START_OVER % STATE_FILE)

    def require_store_admits(self, deployment_id, chain_id, manifest_sha256, config_version, minimum_lifetime):
        """apply-return (E823 Q6 d), read-only, before anything is written: the store holds no deployment, chain head
        or login binding but this install's own (a resumed apply-return finds exactly those). Any other deployment
        or chain, the same chain with another genesis manifest, or a login bound elsewhere refuses, so the owner
        bootstrap and bind-logins.sql never write a second genesis next to an existing one."""
        _require(HEX64.fullmatch(manifest_sha256) is not None, "genesis manifest digest")
        _require(all(str(uuid.UUID(v)) == v for v in (deployment_id, chain_id)), "deployment and chain ids")
        _require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", config_version) is not None
                 and type(minimum_lifetime) is int, "config version and minimum lifetime")
        prelude = ("\\set deployment_id '%s'\n\\set chain_id '%s'\n\\set manifest '%s'\n\\set config_version '%s'\n"
                   "\\set minimum_lifetime '%d'\n" % (deployment_id, chain_id, manifest_sha256, config_version,
                                                     minimum_lifetime)).encode("ascii")
        query = (b"SELECT (SELECT count(*) FROM rb_authority.deployments WHERE id <> :'deployment_id'::uuid)"
                 b" || '|' || (SELECT count(*) FROM rb_access.chain_heads WHERE NOT (deployment_id = "
                 b":'deployment_id'::uuid AND chain_id = :'chain_id'::uuid AND segment_manifest_sha256 = "
                 b"decode(:'manifest', 'hex')))"
                 b" || '|' || (SELECT count(*) FROM rb_authority.lifecycle_logins WHERE NOT (deployment_id = "
                 b":'deployment_id'::uuid AND expected_config = :'config_version' AND minimum_lifetime = "
                 b":'minimum_lifetime'::integer))"
                 b" || '|' || (SELECT count(*) FROM rb_access.native_logins WHERE NOT (deployment_id = "
                 b":'deployment_id'::uuid AND chain_id = :'chain_id'::uuid))"
                 b" || '|' || (SELECT count(*) FROM rb_access.channel_logins WHERE NOT (deployment_id = "
                 b":'deployment_id'::uuid AND chain_id = :'chain_id'::uuid));\n")
        found = self.superuser_query(prelude + query)
        _require(found == "0|0|0|0|0", "the store already holds another deployment, chain or login binding "
                 "(deployments|chain heads|lifecycle|native|channel logins not this install's: %s); nothing was "
                 "written. " % (found or "no answer") + START_OVER % STATE_FILE)

    def bind_logins(self, deployment_id, chain_id, config_version, minimum_lifetime):
        prelude = ("\\set deployment_id '%s'\n\\set chain_id '%s'\n\\set config_version '%s'\n"
                   "\\set minimum_lifetime '%d'\nSET ROLE relaybrain_migration_owner;\n"
                   % (deployment_id, chain_id, config_version, minimum_lifetime)).encode("ascii")
        self.superuser_sql(prelude + self.asset("target-roles/bind-logins.sql"))

    def owner_bootstrap(self, deployment_id, chain_id, issuer, audience, manifest_sha256):
        args = ["owner-bootstrap", "--conninfo", self.migration_conninfo(), "--password-file",
                str(self.estate.root / "secrets" / "migration.pw"), "--deployment", deployment_id, "--chain", chain_id,
                "--issuer", issuer, "--audience", audience, "--manifest-sha256", manifest_sha256]
        if self.state["profile"] == "solo-compose":
            self.compose("run", "--rm", "--no-deps", *self.secret_volume("migration.pw"), "--entrypoint", "python",
                         API_SERVICE, "-I", "-m", "relaybrain.installer", *args, timeout=600)
        else:
            self.run([self.state["venv"] + "/bin/python", "-I", "-m", "relaybrain.installer", *args],
                     user=self.owner(), timeout=600)

    def checkpoint_state(self, deployment_id):
        out = self.superuser_query(
            ("SELECT cp.initialized, d.denied, d.authority_expires_at > clock_timestamp() "
             "FROM rb_authority.deployments d JOIN rb_authority.lifecycle_checkpoints cp ON cp.deployment_id=d.id "
             "WHERE d.id='%s';\n" % deployment_id).encode("ascii"))
        return tuple(part == "t" for part in out.split("|")) if out else (False, True, False)

    def wait_checkpoint(self, deployment_id, *, timeout=CHECKPOINT_WAIT_SECONDS, sleep=time.sleep,
                        clock=time.monotonic):
        """Until the lifecycle checkpoint is initialized, undenied and unexpired (D1 §4 step 6a), or a named refusal."""
        deadline = clock() + timeout
        while True:
            if self.checkpoint_state(deployment_id) == (True, False, True):
                return True
            _require(clock() < deadline, "no initialized, unexpired lifecycle checkpoint within %d s" % timeout)
            sleep(2)

    # systemd ----------------------------------------------------------------------------------------------------
    def install_unit(self, name, text, *, start=True):
        _require(re.fullmatch(r"relaybrain-[a-z-]+\.service", name) is not None, "unit name")
        # DS §9.1 step 2: a unit in the docker group (root-equivalent) is installed only after the operator accepted
        # that grant, shown by name (docker_group_consent); the acceptance is recorded in the install state.
        _require(not grants_docker_group(text) or self.state.get("docker_group_accepted") is True,
                 "%s joins the docker group (root-equivalent) and the operator has not accepted that grant" % name)
        target = os.path.join(self.systemd_dir, name)
        _require(not os.path.islink(target), "refused symbolic link at " + target)
        fd, tmp = tempfile.mkstemp(prefix=".rb-unit-", dir=self.systemd_dir)
        with os.fdopen(fd, "wb") as handle:
            handle.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
        self.run(["systemctl", "daemon-reload"], timeout=60)
        if start:
            self.run(["systemctl", "enable", "--now", name], timeout=120)
            for _attempt in range(10):  # a unit that fails at start leaves "activating" within a few seconds
                state = self.run(["systemctl", "show", "--property=ActiveState", "--value", name],
                                 timeout=30).decode().strip()
                if state != "activating":
                    break
                time.sleep(1)
            if state != "active":
                journal = self.run(["journalctl", "--unit", name, "--lines", "15", "--no-pager", "--output", "cat"],
                                   timeout=30).decode("utf-8", "replace").strip()
                raise InstallerRefused("%s is %s; its last log lines:\n%s" % (name, state, journal))

    # identity of the primary (B6) ----------------------------------------------------------------------------------
    def primary_identity(self, probes):
        found = probes.containers(self.state["core_project"], PG_SERVICE)
        _require(len(found) == 1, "expected one running %s container, found %d" % (PG_SERVICE, len(found)))
        doc = probes.inspect(found[0])
        networks = (doc.get("NetworkSettings") or {}).get("Networks") or {}
        _require(len(networks) == 1, "the PostgreSQL container must sit on exactly one network")
        network = next(iter(networks.values()))
        identity = {"container_id": doc["Id"], "network_id": network["NetworkID"], "address": network["IPAddress"]}
        check_primary_identity(identity)
        return identity


def check_primary_identity(identity):
    _require(type(identity) is dict and set(identity) == {"container_id", "network_id", "address"}, "primary identity")
    for key in ("container_id", "network_id"):
        value = identity[key]
        _require(type(value) is str and HEX64.fullmatch(value) and value != "0" * 64, "primary %s" % key)
    try:
        address = ipaddress.ip_address(identity["address"])
    except (TypeError, ValueError):
        raise InstallerRefused("primary address") from None
    _require(address.version == 4 and not address.is_unspecified and not address.is_loopback, "primary address")
    return identity


# ---------------------------------------------------------------------------------------------------- state

STEPS = ("initialized", "clock-accepted", "registered", "returned", "lifecycle-accepted", "ready")


def load_state(estate):
    state = estate.read_json(STATE_FILE)
    _require(type(state) is dict and state.get("schema_version") == 1 and state.get("step") in STEPS, "install state")
    return state


def save_state(estate, state):
    estate.write_json(STATE_FILE, state, 0o600)


def require_step(state, *allowed):
    _require(state["step"] in allowed, "this step needs the install to be at %s, it is at %s"
             % (" or ".join(allowed), state["step"]))


def new_token():
    return base64.urlsafe_b64encode(_secrets.token_bytes(32)).rstrip(b"=").decode("ascii")


def _subnet_address(subnet):
    network = ipaddress.ip_network(subnet, strict=True)
    _require(network.version == 4 and network.is_private and network.num_addresses >= 16, "--subnet must be a private "
             "IPv4 network of at least 16 addresses")
    return str(network.network_address + 10)


# ---------------------------------------------------------------------------------------------------- step 1-3: init

def install_helper(estate, *, helper, helper_sha256, profile, runner, source, files=None):
    """The clock helper (D1 §3.7, DS §9.1 step 1). Its sha256 is mandatory and comes from the operator out of band; it
    is never taken from the place the binary came from. host-units may build it from the shipped source instead."""
    target_rel = "bin/clock_probe"
    if helper is None and profile == "host-units":
        estate.ensure_dir("build", 0o700)
        estate.write("build/clock_probe.c", asset_bytes(source, "clock_probe.c"), 0o600)
        runner(["cc", "-O2", "-Wall", "-Werror", "-static", "-o", str(estate.root / "build" / "clock_probe"),
                str(estate.root / "build" / "clock_probe.c")], timeout=300)
        data = estate.read("build/clock_probe", 4 << 20)
    else:
        _require(helper is not None or files is not None, "--clock-probe is required for this profile")
        source = files["bin/clock_probe"] if helper is None else helper
        _require(type(helper_sha256) is str and HEX64.fullmatch(helper_sha256) is not None,
                 "--clock-probe-sha256 is required: the helper's digest from the release, given out of band (the "
                 "signed release manifest of D1 §3.7 does not exist yet)")
        data = read_regular(os.path.abspath(source), 4 << 20)
        _require(hashlib.sha256(data).hexdigest() == helper_sha256, "the clock helper is not the pinned binary")
    estate.ensure_dir("bin", 0o755)
    estate.write(target_rel, data, 0o755)  # root-owned, not writable by the service uid (clock_collector checks)
    return str(estate.root / target_rel), hashlib.sha256(data).hexdigest()


def check_venv(venv):
    """The venv the host units and clockd run from: root-owned and writable by no one else (a writable venv would let
    its writer replace the clock evidence service)."""
    root = real_root(venv, "--venv")
    for rel in ("", "bin", "bin/relaybrain-clockd", "bin/relaybrain-pg-source", "bin/python"):
        target = root / rel if rel else root
        info = os.stat(target)
        _require(info.st_uid == 0 and not info.st_mode & 0o022, "%s must be owned by root and not group/other-writable"
                 % target)
    return str(root)


def write_estate(estate, state, facts):
    """Directories, passwords, the channel bearer, TLS, PostgreSQL parameter files and the configurations, each with the
    owner and mode its reader needs (B5: every file a container or unit reads belongs to PUID:PGID)."""
    owner = (state["puid"], state["pgid"])
    for rel, mode, own in (("secrets", 0o700, owner), ("config", 0o700, owner), ("public", 0o755, owner),
                           ("postgres", 0o755, None), ("postgres/conf", 0o755, owner), ("postgres/tls", 0o700, owner),
                           ("postgres/ca-public", 0o755, owner), ("pki", 0o700, None), ("pgdata", 0o700, owner),
                           ("cas", 0o700, owner), ("staging", 0o700, owner), ("tls", 0o755, owner), ("gateway", 0o755, owner)):
        estate.ensure_dir(rel, mode, own)
    # The channel bearer gets a value here only so that its file exists for the API's single-file mount from step 4 on;
    # `register` (step 5) always replaces it with the bearer the core is given.
    for filename in (SUPERUSER_PASSWORD_FILE, CHANNEL_SECRET_FILE) + tuple(f for _r, f in LOGIN_PASSWORD_FILES):
        rel = "secrets/" + filename
        if not os.path.lexists(estate.path(rel)):
            estate.write(rel, (new_token() + "\n").encode("ascii"), 0o600, owner)
        else:
            estate.own(rel, 0o600, owner)
    names = [PG_SERVICE, state["pg_address"]]
    tls = make_pg_tls(names)
    estate.write("pki/pg-ca-key.pem", tls["ca_key"], 0o600)  # root only, never mounted
    estate.write("postgres/tls/ca.pem", tls["ca"], 0o644, owner)
    estate.write("postgres/tls/server.pem", tls["server"], 0o644, owner)
    estate.write("postgres/tls/server-key.pem", tls["server_key"], 0o600, owner)
    estate.write("postgres/ca-public/ca.pem", tls["ca"], 0o644, owner)
    estate.write("postgres/conf/postgresql.conf", asset_bytes(state["source_dir"], "postgresql.conf"), 0o644, owner)
    estate.write("postgres/conf/pg_hba.conf", asset_bytes(state["source_dir"], "pg_hba.conf"), 0o644, owner)
    estate.write("postgres/passwd", ("postgres:x:%d:%d:postgres:/var/lib/postgresql:/usr/sbin/nologin\n"
                                     % owner).encode("ascii"), 0o644, owner)
    est = str(estate.root)
    database = {"host": PG_SERVICE, "hostaddr": state["pg_address"], "port": 5432, "dbname": DATABASE,
                "sslrootcert_file": est + "/postgres/ca-public/ca.pem", "connect_timeout": 3}
    if state["profile"] == "solo-compose":
        clock = {"clockd": {"socket": CLOCKD_SOCKET_DIR + "/" + clockd_protocol.SOCKET_NAME, "uid": state["puid"]},
                 "bounds": {}}
        server = {"host": "0.0.0.0", "port": API_PORT}
    else:
        clock = {"helper": state["helper"], "helper_sha256": state["helper_sha256"], "bounds": {},
                 "primary": state["primary"]}
        server = {"host": "127.0.0.1", "port": API_PORT}
    # `bounds`, `admission` and `renewal_seconds` stay empty until the operator accepts measured values (D1 §3.7: no
    # default numbers are ever written); the harness's accept step fills them.
    cas_path = (DATA_MOUNT + "/cas") if state["profile"] == "solo-compose" else (est + "/cas")
    staging_path = (DATA_MOUNT + "/staging") if state["profile"] == "solo-compose" else (est + "/staging")
    docs_block = {
        "staging_dir": staging_path,
        "digester_socket": DIGEST_SOCKET_DIR + "/digest.sock",
        "enabled": (not bool(state.get("read_only"))) and bool(state.get("digester")),
    }
    logins_block = {
        "native": {"user": "relaybrain_native", "password_file": est + "/secrets/native.pw"},
        "channel": {"user": "relaybrain_channel", "password_file": est + "/secrets/channel.pw"},
    }
    if not state.get("read_only"):
        from .foundation.postgres import deployment_config as _dc
        gov_pw = estate.read("secrets/governor.pw").decode("ascii").rstrip("\r\n")
        gov_r_pw = estate.read("secrets/governor_reader.pw").decode("ascii").rstrip("\r\n")
        db_obj = _dc.Database(database["host"], database["hostaddr"], 5432, DATABASE, database["sslrootcert_file"], 3)
        estate.write("secrets/governor.conninfo", (_dc.conninfo(db_obj, "relaybrain_governor", gov_pw, "relaybrain-pg-governor") + "\n").encode("ascii"), 0o600, owner)
        estate.write("secrets/governor_reader.conninfo", (_dc.conninfo(db_obj, "relaybrain_governor_reader", gov_r_pw, "relaybrain-pg-governor-reader") + "\n").encode("ascii"), 0o600, owner)
        logins_block["governor"] = {"user": "relaybrain_governor", "password_file": est + "/secrets/governor.pw"}
    existing_api = estate.read_json("config/api.json") if os.path.lexists(estate.path("config/api.json")) else None
    existing_ingest = estate.read_json("config/ingest.json") if os.path.lexists(estate.path("config/ingest.json")) else None
    from .foundation.postgres.notes import derive_api_categories
    preserved_cats = derive_api_categories(
        existing_api.get("categories") if isinstance(existing_api, dict) else None,
        ingest_cfg=existing_ingest,
        codemap_enabled=codemap_enabled(state),
    )
    api = {"schema_version": 1,
           "deployment": {"id": state["deployment_id"], "issuer": None, "audience": None, "chain": state["chain_id"]},
           "database": database,
           "logins": logins_block,
           "channel_secret_file": est + "/secrets/" + CHANNEL_SECRET_FILE, "public_key_files": {}, "cas": cas_path,
           "categories": preserved_cats,
           "documents": docs_block, "resources": {"replicas": 1, "database_budget": 32},
           "clock": clock, "server": server, "startup_timeout": 5, "ready_wait": 3,
           # Item 7 / E1126 Q2: the keyword-only entry is written at init, so the API answers a meaning search with
           # the explicit keyword fallback from its first start; `embedder` replaces it with the vector driver.
           "drivers": [{"type": "lexical"}, {"type": "keyword-only"}]}
    if not state.get("read_only"):
        api["governor"] = {
            "target": "native",
            "native": {
                "write_conninfo_file": est + "/secrets/governor.conninfo",
                "read_conninfo_file": est + "/secrets/governor_reader.conninfo",
                "deployment_id": state["deployment_id"],
                "cas_root": cas_path,
                "private_markers": [],
            },
        }
    ingest_cfg = {"schema_version": 1, "deployment": {"id": state["deployment_id"], "issuer": None, "audience": None},
                  "database": database,
                  "login": {"user": "relaybrain_ingest", "password_file": est + "/secrets/ingest.pw"},
                  "cas": cas_path, "digester": {"socket": DIGEST_SOCKET_DIR + "/digest.sock", "uid": DIGEST_UID},
                  "documents": docs_block}
    if isinstance(existing_ingest, dict):
        if isinstance(existing_ingest.get("relayhall_source"), dict):
            ingest_cfg["relayhall_source"] = existing_ingest["relayhall_source"]
        if isinstance(existing_ingest.get("embedding"), dict):
            ingest_cfg["embedding"] = existing_ingest["embedding"]
    lifecycle = {"schema_version": 1,
                 "deployment": {"id": state["deployment_id"], "issuer": None, "audience": None},
                 "database": {k: database[k] for k in ("host", "hostaddr", "dbname", "sslrootcert_file")},
                 "login": {"user": "relaybrain_lifecycle", "password_file": est + "/secrets/lifecycle.pw"},
                 "public_key_files": {}, "config_version": None, "admission": {}, "renewal_seconds": None,
                 "snapshot_file": state["snapshot_file"]}
    estate.write_json("config/api.json", api, 0o600, owner)
    if os.path.lexists(estate.path("config/lifecycle.json")):
        lifecycle = estate.read_json("config/lifecycle.json")
        if state["profile"] == "solo-compose":
            lifecycle["codemap"] = {
                "enabled": True,
                "snapshot_file": CODEMAP_GUARDIAN_SOCKET_DIR + "/verified-snapshot.json",
            }
        else:
            lifecycle["codemap"] = {
                "enabled": True,
                "guardian_socket": CODEMAP_GUARDIAN_SOCKET_DIR + "/codemap-guardian.sock",
                "expected_supervisor_uid": state["puid"],
                "hmac_secret_file": est + "/secrets/" + CODEMAP_HMAC_SECRET_FILE,
                "snapshot_file": CODEMAP_GUARDIAN_SOCKET_DIR + "/verified-snapshot.json",
            }
        estate.write_json("config/lifecycle.json", lifecycle, 0o600, owner)
    estate.write_json("config/ingest.json", ingest_cfg, 0o600, owner)
    estate.write_json("config/lifecycle.json", lifecycle, 0o600, owner)
    if codemap_enabled(state):
        write_codemap_config(estate, state)


def write_codemap_config(estate, state):
    """Create sealed forge-credentials dir (0700), config/codemap.json (0600), and enable codemap in config/api.json."""
    owner = (state["puid"], state["pgid"])
    est = str(estate.root)
    cm = state.get("codemap") or {}
    estate.ensure_dir("secrets", 0o700, owner)
    estate.ensure_dir(CODEMAP_FORGE_CREDS_DIR, 0o700, owner)
    if state["profile"] == "host-units":
        estate.ensure_dir("codemap-mirrors", 0o700, owner)
    hmac_rel = "secrets/" + CODEMAP_HMAC_SECRET_FILE
    hmac_path = estate.path(hmac_rel)
    if os.path.lexists(hmac_path):
        from .foundation.postgres.codemap_client import CodemapSecretInvalidError, parse_codemap_hmac_secret
        try:
            parse_codemap_hmac_secret(read_regular(str(hmac_path), 128), source=str(hmac_path))
            estate.own(hmac_rel, 0o400, owner)
        except CodemapSecretInvalidError:
            estate.write(hmac_rel, (new_token() + "\n").encode("ascii"), 0o400, owner)
    else:
        estate.write(hmac_rel, (new_token() + "\n").encode("ascii"), 0o400, owner)
    api = estate.read_json("config/api.json")
    cas_path = (DATA_MOUNT + "/cas") if state["profile"] == "solo-compose" else (est + "/cas")
    database = {"host": PG_SERVICE, "hostaddr": state["pg_address"], "port": 5432, "dbname": DATABASE,
                "sslrootcert_file": est + "/postgres/ca-public/ca.pem", "connect_timeout": 3}
    mirrors_dir = CODEMAP_MIRRORS_MOUNT if state["profile"] == "solo-compose" else (est + "/codemap-mirrors")
    creds_dir = CODEMAP_FORGE_CREDS_MOUNT if state["profile"] == "solo-compose" else (est + "/" + CODEMAP_FORGE_CREDS_DIR)
    qdrant_url = (
        ("http://%s:%d" % (CODEMAP_QDRANT_SERVICE, CODEMAP_QDRANT_PORT))
        if state["profile"] == "solo-compose"
        else (cm.get("qdrant_url") or ("http://127.0.0.1:%d" % CODEMAP_QDRANT_PORT))
    )
    codemap_cfg = {
        "schema_version": 1,
        "deployment_id": state["deployment_id"],
        "database": database,
        "login": {"user": "relaybrain_codemap", "password_file": est + "/secrets/codemap.pw"},
        "cas": cas_path,
        "mirrors_dir": mirrors_dir,
        "mirrors_quota_bytes": CODEMAP_MIRRORS_QUOTA_BYTES,
        "forge_credentials_dir": creds_dir,
        "worker_socket": CODEMAP_WORKER_SOCKET_DIR + "/codemap-worker.sock",
        "guardian_socket": CODEMAP_GUARDIAN_SOCKET_DIR + "/codemap-guardian.sock",
        "hmac_secret_file": est + "/secrets/" + CODEMAP_HMAC_SECRET_FILE,
        "snapshot_file": CODEMAP_GUARDIAN_SOCKET_DIR + "/verified-snapshot.json",
        "qdrant_url": qdrant_url,
        "allowed_hosts": cm.get("allowed_hosts", ""),
        "enabled": True,
        "public_key_files": dict(api.get("public_key_files") or {}),
        "order_issuer": (api.get("deployment") or {}).get("issuer", ""),
        "order_audience": (api.get("deployment") or {}).get("audience", ""),
    }
    estate.write_json("config/codemap.json", codemap_cfg, 0o600, owner)
    cats = list(api.get("categories") or [])
    if "relaybrain:codemap" not in cats:
        cats.append("relaybrain:codemap")
    api["categories"] = cats
    api["codemap"] = {
        "enabled": True,
        "guardian_socket": CODEMAP_GUARDIAN_SOCKET_DIR + "/codemap-guardian.sock",
        "expected_supervisor_uid": state["puid"],
        "hmac_secret_file": est + "/secrets/" + CODEMAP_HMAC_SECRET_FILE,
    }
    estate.write_json("config/api.json", api, 0o600, owner)


def content_preflight(estate, runner, owner, source):
    """Owner ruling E584: pipeline, catch-up and erasure resolve to one content directory (all three are the estate's
    cas directory here). Runs the shipped preflight as PUID:PGID, the uid the processes run as."""
    estate.ensure_dir("assets", 0o755)
    estate.write("assets/preflight_content_dir.py", asset_bytes(source, "preflight_content_dir.py"), 0o644)
    cas = str(estate.root / "cas")
    runner([sys.executable, "-I", str(estate.root / "assets" / "preflight_content_dir.py"),
            "--pipeline", cas, "--catch-up", cas, "--erasure", cas], user=owner, timeout=60)


SERVICE_ACCOUNT = "relaybrain-core"


def ensure_service_account(probes, runner, owner):
    """systemd starts relaybrain-clockd as the core's PUID:PGID only when both resolve on the host (a uid with no
    passwd entry fails the unit with status 217/USER, found by the clean-machine drill). The core's uid usually lives
    only inside its container, so the installer gives it a system account with no login shell, no home and a locked
    password: exactly what clockd's account rule (D1 §3.1) admits. An existing entry is never changed; it was
    already checked by that rule. Returns what was created, so `uninstall --purge` removes exactly that."""
    created = {"group": False, "user": False}
    if not probes.gid_known(owner[1]):
        runner(["groupadd", "--system", "--gid", str(owner[1]), SERVICE_ACCOUNT], timeout=60)
        created["group"] = True
    if not probes.uid_known(owner[0]):
        runner(["useradd", "--system", "--uid", str(owner[0]), "--gid", str(owner[1]), "--no-create-home",
                "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", SERVICE_ACCOUNT], timeout=60)
        created["user"] = True
    return created


# ---------------------------------------------------------------------------------------------------- consent (DS §9.1 step 2)

DOCKER_GROUP_LINE = re.compile(rb"^SupplementaryGroups=.*\bdocker\b", re.M)


def grants_docker_group(unit_text):
    """True when a unit (its text as installed) puts its process in the docker group."""
    return DOCKER_GROUP_LINE.search(unit_text) is not None


def docker_group_units(source, profile):
    """The unit templates this profile installs that join the docker group, read from the templates themselves."""
    names = (CLOCKD_UNIT,) if profile == "solo-compose" else HOST_UNITS
    return [name for name in names if grants_docker_group(asset_bytes(source, name))]


def docker_group_consent(*, units, owner, account, accept, input_fn, output):
    """DS §9.1 step 2 / D1 §3.1: before any unit in the docker group is installed, the operator is shown that the
    grant is root-equivalent (and, in the same disclosure, the system account the installer would create), and must
    accept it explicitly: `--accept-docker-group`, or `y` at the prompt on a terminal. Anything else refuses, and
    nothing has been changed yet."""
    if not units:
        return False
    lines = ["Privilege grant (DS §9.1 step 2): %s will run as uid %d, gid %d WITH the docker group."
             % (", ".join(units), owner[0], owner[1]),
             "Membership of the docker group is ROOT-EQUIVALENT on this host: any process of that uid and group can "
             "drive the Docker daemon and through it read or change every file on this host."]
    if account["user"] or account["group"]:
        made = [kind for kind in ("group", "user") if account[kind]]
        lines.append("The installer will also create the system %s %s (uid %d, gid %d): no login shell "
                     "(/usr/sbin/nologin), no home directory, locked password; uninstall --purge removes it."
                     % (" and ".join(made), SERVICE_ACCOUNT, owner[0], owner[1]))
    output.write("\n".join(lines) + "\n")
    if accept:
        output.write("Accepted with --accept-docker-group.\n")
        return True
    _require(input_fn is not None, "the docker group grant needs explicit acceptance: pass --accept-docker-group or "
             "run on a terminal and answer y; nothing was installed")
    answer = input_fn("Accept this root-equivalent grant? [y/N] ")
    _require(type(answer) is str and answer.strip().lower() in ("y", "yes"),
             "the operator did not accept the docker group grant; nothing was installed")
    return True


START_OVER = ("init never starts a second deployment over an existing one (owner ruling E823 Q6 d: one audit chain "
              "per store): use a new --estate directory, or run `relaybrain install uninstall --purge` and then "
              "remove %s")


def refuse_existing_install(estate):
    """Owner ruling E823 Q6 d: the genesis custody record stands only because the installer refuses when a chain may
    already exist. An estate with an install state, or with a PostgreSQL data directory that holds anything, is an
    existing install: init refuses before it changes anything. An EMPTY data directory is what a failed earlier init
    leaves (write_estate creates it before PostgreSQL first starts, and the state is saved only after that), and that
    init may run again."""
    state = estate.path(STATE_FILE)
    _require(not os.path.lexists(state), "an install already exists here (%s). " % state + START_OVER % STATE_FILE)
    pgdata = estate.path("pgdata")
    if os.path.lexists(pgdata):
        _require(os.path.isdir(pgdata) and not os.listdir(pgdata),
                 "the PostgreSQL data directory %s is not empty: it may hold a deployment and its chain. " % pgdata
                 + START_OVER % STATE_FILE)


def run_init(args, *, estate, probes, runner, output, systemd_dir="/etc/systemd/system", input_fn=None):
    if getattr(args, "with_codemap", False):
        require_codemap_enable_permitted()  # before anything is read, written or started
    refuse_existing_install(estate)
    facts = check_host(probes, args.profile, core_project=args.core_project, backend_service=args.backend_service,
                       service_user=args.service_user)
    owner = (facts["puid"], facts["pgid"])
    _require(not args.air_gapped or args.bundle_dir, "--air-gapped needs --bundle-dir")
    _require(args.source_dir is not None, "--source-dir is required: the RelayBrain source tree of this release "
             "(the deployment files and, for solo-compose, the images' Dockerfile)")
    source = source_tree(args.source_dir)
    account = ({"group": not probes.gid_known(owner[1]), "user": not probes.uid_known(owner[0])}
               if args.profile == "solo-compose" else {"group": False, "user": False})
    accepted = docker_group_consent(units=docker_group_units(source, args.profile), owner=owner, account=account,
                                    accept=args.accept_docker_group, input_fn=input_fn, output=output)
    with_codemap = bool(getattr(args, "with_codemap", False))
    cm_source = None
    if with_codemap:
        _require(getattr(args, "codemap_source_dir", None) is not None,
                 "--with-codemap requires --codemap-source-dir")
        cm_source = codemap_source_tree(args.codemap_source_dir)
    files = verify_airgap_bundle(args.bundle_dir, with_codemap=with_codemap) if args.air_gapped else None
    state = {"schema_version": 1, "step": "initialized", "profile": args.profile, "puid": owner[0], "pgid": owner[1],
             "daemon": facts["daemon"],
             "core_project": args.core_project if args.profile == "solo-compose" else "relaybrain", "air_gapped": bool(args.air_gapped), "read_only": bool(getattr(args, "read_only", False)),
             "deployment_id": str(uuid.uuid4()), "chain_id": str(uuid.uuid4()), "subnet": args.subnet,
             "pg_address": _subnet_address(args.subnet), "image_tag": args.image_tag, "venv": check_venv(args.venv),
             "endpoint_host": args.endpoint_host, "source_dir": source, "docker_group_accepted": accepted,
             "service_account_created": {"group": False, "user": False}}
    if with_codemap:
        state["codemap"] = {
            "enabled": True,
            "source_dir": cm_source,
            "image_tag": getattr(args, "codemap_image_tag", None) or args.image_tag,
            "qdrant_url": getattr(args, "codemap_qdrant_url", None),
            "allowed_hosts": getattr(args, "codemap_allowed_hosts", "") or "",
        }
    if args.profile == "solo-compose":
        networks = facts["core_networks"]
        _require(args.core_network in networks if args.core_network else len(networks) == 1,
                 "the core backend is on %s: name the one the core dials from with --core-network" % networks)
        state["core_network"] = args.core_network or networks[0]
        state["snapshot_file"] = LIFECYCLE_MOUNT + "/" + SNAPSHOT_NAME
    else:
        _require(args.snapshot_dir is not None, "host-units needs --snapshot-dir (where the core's exporter writes)")
        state["snapshot_file"] = os.path.join(real_root(args.snapshot_dir, "--snapshot-dir"), SNAPSHOT_NAME)
        state["core_network"] = None
    helper, digest = install_helper(estate, helper=args.clock_probe, helper_sha256=args.clock_probe_sha256,
                                    profile=args.profile, runner=runner, source=state["source_dir"], files=files)
    state.update(helper=helper, helper_sha256=digest)
    ops = Operations(estate, state, runner, systemd_dir=systemd_dir, output=output)
    # One collection through the installed helper: the helper runs and the kernel reports a synchronized clock.
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        cc.HostCollector(helper, digest, boot).collect()
    except cc.ClockUnavailable:
        raise InstallerRefused("the installed clock helper does not yield a synchronized observation") from None
    if args.profile == "solo-compose":
        estate.ensure_dir("clockd", 0o755)
        estate.write_json("clockd/clockd.json", {
            "schema_version": 1, "socket_dir": CLOCKD_SOCKET_DIR, "helper": helper, "helper_sha256": digest,
            "compose": {"project": args.core_project, "service": PG_SERVICE, "network": INTERNAL_NETWORK,
                        "projects": [args.core_project]}}, 0o644)
        clockd.load_config(str(estate.root / "clockd" / "clockd.json"))
        state["primary"] = None
    else:
        state["primary"] = None  # taken from the running container below, or from --primary-* (checked equal)
    write_estate(estate, state, facts)
    estate.write("gateway/nginx.conf", render_gateway_conf(API_SERVICE if args.profile == "solo-compose"
                                                            else "127.0.0.1", with_codemap=with_codemap), 0o644, owner)
    content_preflight(estate, runner, owner, state["source_dir"])
    if args.profile == "solo-compose":
        if args.air_gapped:
            state["images"] = ops.load_images(files, with_codemap=with_codemap)
        else:
            state["images"] = {"pg": ops.pull_pinned(PG_IMAGE), "gateway": ops.pull_pinned(GATEWAY_IMAGE), "llamacpp": ops.pull_pinned(LLAMACPP_IMAGE)}
            if with_codemap:
                state["images"]["codemap_qdrant"] = ops.pull_pinned(CODEMAP_QDRANT_IMAGE)
            ops.build_images(state["source_dir"])
            if with_codemap:
                ops.build_codemap_images(cm_source)
        estate.write(OVERLAY_FILE, render_overlay(estate.root, state), 0o644)
        state["service_account_created"] = ensure_service_account(probes, runner, owner)
        save_state(estate, state)  # recorded before the unit starts, so --purge finds the account after any failure
        ops.install_unit(CLOCKD_UNIT, render_unit(state["source_dir"], "relaybrain-clockd.service", {
            "RELAYBRAIN_PUID": str(owner[0]), "RELAYBRAIN_PGID": str(owner[1]),
            "RELAYBRAIN_CLOCKD_EXEC": state["venv"] + "/bin/relaybrain-clockd",
            "RELAYBRAIN_CLOCKD_CONFIG": str(estate.root / "clockd" / "clockd.json")}))
    else:
        if args.air_gapped:
            state["images"] = ops.load_images(files)
        else:
            state["images"] = {"pg": ops.pull_pinned(PG_IMAGE), "gateway": ops.pull_pinned(GATEWAY_IMAGE)}
        estate.write(OVERLAY_FILE, render_host_units_compose(estate.root, state), 0o644)
    save_state(estate, state)
    if args.profile == "solo-compose":
        ops.prepare_volumes()
    ops.start_pg()
    ops.require_fresh_store()  # E823 Q6 d, at the store itself: nothing is provisioned into an existing one
    if args.profile == "host-units":
        observed = ops.primary_identity(probes)
        given = {k: v for k, v in (("container_id", args.primary_container_id), ("network_id", args.primary_network_id),
                                   ("address", args.primary_address)) if v is not None}
        for key, value in given.items():
            _require(value == observed[key], "--primary-%s does not match the running container"
                     % key.replace("_", "-"))
        state["primary"] = check_primary_identity(observed)
        api = estate.read_json("config/api.json")
        api["clock"]["primary"] = state["primary"]
        estate.write_json("config/api.json", api, 0o600, owner)
    verified = ops.provision()
    if with_codemap:
        ops.provision_codemap(cm_source)
    state["schema_version_applied"] = verified.get("version", verified.get("applied"))
    save_state(estate, state)
    output.write("Initialized: PostgreSQL started, roles provisioned, migrations verified. Next: relaybrain install "
                 "soak-clock --estate %s\n" % estate.root)
    return state


def render_host_units_compose(estate, state):
    """host-units: the PostgreSQL container on a private bridge the host units reach (docs/dev-pg-candidate.md), and the
    TLS gateway on the host network in front of the API's loopback listener (DS §9.4, Solo as built)."""
    doc = parse_json(render_overlay(estate, dict(state, core_network="unused", lifecycle_volume=None)), "overlay")
    gateway = doc["services"][GATEWAY_SERVICE]
    del gateway["networks"]
    gateway["network_mode"] = "host"
    services = {PG_SERVICE: doc["services"][PG_SERVICE], GATEWAY_SERVICE: gateway}
    return (json.dumps({"services": services, "secrets": doc["secrets"],
                        "networks": {INTERNAL_NETWORK: {"ipam": {"config": [{"subnet": state["subnet"]}]}}}},
                       indent=2, sort_keys=True) + "\n").encode("utf-8")


# ---------------------------------------------------------------------------------------------------- step 4: clock soak

def harness(estate, state, runner, service, args, *, secrets=(), interactive=True):
    """relaybrain-timing-harness as PUID:PGID with the operator's terminal (the accept prompt).

    On solo-compose both parts run inside the compose project, never as a host process of the PUID: relaybrain-clockd
    refuses every resolve while a process of its uid runs on the host outside the compose containers (D1 §3.1), and its
    socket is mounted into relaybrain-api only. The clock part therefore runs in a one-off relaybrain-api container
    (its clockd socket, CA and native login are that service's mounts); the lifecycle part runs in the lifecycle image,
    which holds the snapshot mount at the path its configuration names. The configuration directory is mounted
    writable for the accept step and the measurement; `secrets` adds single secret files for this run only. On
    host-units the harness runs on the host from the venv (no clockd there: the units read the helper directly)."""
    config_dir = str(estate.root / "config")
    if state["profile"] == "solo-compose":
        ops = Operations(estate, state, runner)
        return ops.compose("run", "--rm", "--no-deps", *(["--no-TTY"] if not interactive else []),
                           "--volume", config_dir + ":" + config_dir, *ops.secret_volume(*secrets),
                           "--entrypoint", "relaybrain-timing-harness", service, *args,
                           interactive=interactive, timeout=6 * 3600)
    return runner([state["venv"] + "/bin/relaybrain-timing-harness", *args], user=(state["puid"], state["pgid"]),
                  interactive=interactive, timeout=6 * 3600)


def systemctl_daemons(runner):
    """`systemctl show` of the discipline daemons on the host, through the installer's runner (root, the host)."""
    return runner(["systemctl", "show", *cc.DAEMONS, "--property=Id,ActiveState,InvocationID"], timeout=30)


def host_daemon_facts(state, runner, *, timesyncd_configs=None, chrony_configs=None):
    """D1 §3.7 part 1 reads the active discipline daemon and its maximum poll interval from the daemon's own
    configuration. Inside the API image there is neither systemctl nor that configuration, so the root installer
    reads both here, on the host, through timing_harness.detect_daemon_max_poll (the harness's own parser), and passes
    the result in. The daemon must still be the one init checked."""
    from . import timing_harness as th  # noqa: PLC0415 - the harness needs the signing stack
    try:
        unit, max_poll, required = th.detect_daemon_max_poll(
            systemctl_show=lambda: systemctl_daemons(runner),
            timesyncd_configs=th.TIMESYNCD_CONFIGS if timesyncd_configs is None else timesyncd_configs,
            chrony_configs=cc.CHRONY_CONFIGS if chrony_configs is None else chrony_configs)
    except th.HarnessRefused as error:
        raise InstallerRefused("the host's discipline daemon: " + str(error)) from None
    _require(unit == state["daemon"], "the active discipline daemon is %s, init checked %s: run init again"
             % (unit, state["daemon"]))
    return unit, max_poll, required


def run_soak_clock(args, *, estate, runner, output):
    state = load_state(estate)
    require_step(state, "initialized", "clock-accepted")
    config = str(estate.root / "config")
    accept_auto = bool(getattr(args, "accept_measured_bounds", False))
    argv = ["clock", "--api-config", config + "/api.json", "--out", config + "/clock-measurement.json", "--accept"]
    if accept_auto:
        argv.append("--accept-measured-bounds")
    if state["profile"] == "solo-compose":
        unit, max_poll, required = host_daemon_facts(state, runner)
        argv += ["--daemon-unit", unit, "--daemon-max-poll-seconds", str(max_poll)]
        output.write("Clock soak: %s, maximum poll interval %d s (read on the host), soak window at least %d s; it "
                     "runs in a one-off %s container, then asks you to accept the computed bounds.\n"
                     % (unit, max_poll, required, API_SERVICE))
        output.flush()
    if args.duration is not None:
        argv += ["--duration", str(args.duration)]
    harness(estate, state, runner, API_SERVICE, argv, interactive=not accept_auto)
    accepted = estate.read_json("config/api.json").get("clock", {}).get("bounds")
    _require(type(accepted) is dict and accepted, "the clock bounds were not accepted; config/api.json is unchanged")
    state["step"] = "clock-accepted"
    save_state(estate, state)
    return state


# ---------------------------------------------------------------------------------------------------- step 5: register

def network_subnets(runner, network):
    """The IPv4 subnets of a Docker network (its IPAM configuration), each a private network the core's dial policy
    can admit: never loopback, link-local or unspecified."""
    raw = runner(["docker", "network", "inspect", "--format", "{{json .IPAM.Config}}", network], timeout=30)
    config = parse_json(raw.strip() or b"null", "docker network inspect " + network)
    _require(type(config) is list and config, "the network %s has no IPAM subnet" % network)
    subnets = []
    for entry in config:
        subnet = entry.get("Subnet") if type(entry) is dict else None
        try:
            parsed = ipaddress.ip_network(subnet, strict=True)
        except (TypeError, ValueError):
            raise InstallerRefused("the network %s has an unreadable subnet %r" % (network, subnet)) from None
        if parsed.version != 4:
            continue  # the gateway is dialled on its IPv4 address on this network
        _require(parsed.is_private and not (parsed.is_loopback or parsed.is_link_local or parsed.is_unspecified),
                 "the network %s subnet %s is not a private network the core can allow" % (network, parsed))
        subnets.append(str(parsed))
    _require(subnets, "the network %s has no IPv4 subnet" % network)
    return subnets


def run_register(args, *, estate, runner, output):
    state = load_state(estate)
    require_step(state, "clock-accepted", "registered")
    owner = (state["puid"], state["pgid"])
    host = args.endpoint_host or state["endpoint_host"]
    # The core dials a private endpoint only inside its Service's allowedNetworks (KnowledgeDialClient: an empty list
    # admits public addresses only). On solo-compose the gateway's address is on the core's compose network.
    allowed = network_subnets(runner, state["core_network"]) if state["profile"] == "solo-compose" else None
    estate.write("secrets/" + CHANNEL_SECRET_FILE, (new_token() + "\n").encode("ascii"), 0o600, owner)
    cert = make_gateway_certificate([host])
    estate.write("tls/gateway-key.pem", cert["key"], 0o600, owner)
    estate.write("tls/gateway.pem", cert["pem"], 0o644, owner)
    base = "https://%s:%d" % (host, GATEWAY_PORT)
    api_cfg = estate.read_json("config/api.json") if os.path.lexists(estate.path("config/api.json")) else None
    ingest_cfg = estate.read_json(_ingest_rel(state)) if os.path.lexists(estate.path(_ingest_rel(state))) else None
    write_ep, ks_desc = _build_knowledge_descriptor(state, base_endpoint=base, api_cfg=api_cfg, ingest_cfg=ingest_cfg)
    bundle = build_registration_bundle(name=args.name, slug=args.slug, endpoint=base + "/knowledge/search",
                                       get_endpoint=base + "/knowledge/get", write_endpoint=write_ep,
                                       descriptor_knowledge=ks_desc, certificate_pem=cert["pem"].decode("ascii"))
    estate.write_json("registration-bundle.json", bundle, 0o644)
    state.update(step="registered", endpoint_host=host, certificate_sha256=cert["sha256"],
                 certificate_not_after=cert["not_after"], slug=args.slug, bundle_name=args.name, allowed_networks=allowed)
    save_state(estate, state)
    ops = Operations(estate, state, runner, output=output)
    ops.compose("up", "--detach", "--no-deps", GATEWAY_SERVICE, timeout=600)
    output.write("Registration bundle: %s/registration-bundle.json\n" % estate.root)
    output.write("Endpoint: %s/knowledge/search\nCertificate sha256: %s\nConfirm on the Services page: %s\n"
                 % (base, cert["sha256"], display_fingerprint(cert["sha256"])))
    if allowed is not None:
        output.write("allowedNetworks: %s\nEnter exactly these as the Service's allowed networks when you register "
                     "the bundle: the gateway is a private endpoint on the core's network %s, and the core refuses "
                     "to dial a private address outside them.\n" % (json.dumps(allowed), state["core_network"]))
    else:
        output.write("allowedNetworks: the network of the address %s resolves to from the core (host-units: the "
                     "gateway listens on this host's network); the core refuses a private address outside them.\n"
                     % host)
    output.write("Channel bearer: %s/secrets/%s (mode 0600, never printed). Place it in the core's "
                 "RELAYHALL_KNOWLEDGE_SOURCE_CREDENTIALS under the reference the Service row records.\n"
                 % (estate.root, CHANNEL_SECRET_FILE))
    output.write("Then on the core: sudo ./setup.sh --with-knowledge-exporter --service <Service id>, restart the core "
                 "once, download the return bundle and run: relaybrain install apply-return --estate %s --bundle "
                 "<return bundle file>\n" % estate.root)
    return bundle


# ---------------------------------------------------------------------------------------------------- step 6: return

def genesis_manifest(state, service_id):
    """The custody manifest whose digest starts this deployment's audit chain (final_access genesis)."""
    return (json.dumps({"schema": "relaybrain-install-genesis/1", "deployment": state["deployment_id"],
                        "chain": state["chain_id"], "service": service_id, "profile": state["profile"]},
                       sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def lifecycle_snapshot_path(state, runner, volume):
    if state["profile"] == "solo-compose":
        mount = runner(["docker", "volume", "inspect", "--format", "{{.Mountpoint}}", volume], timeout=30)
        return os.path.join(mount.decode().strip(), SNAPSHOT_NAME)
    return state["snapshot_file"]


def run_apply_return(args, *, estate, runner, output):
    state = load_state(estate)
    require_step(state, "registered")
    owner = (state["puid"], state["pgid"])
    bundle = parse_json(read_regular(os.path.abspath(args.bundle), MAX_JSON_BYTES), "return bundle")
    parsed = validate_return_bundle(bundle, state["certificate_sha256"])
    snapshot = read_regular(lifecycle_snapshot_path(state, runner, args.lifecycle_volume), MAX_SNAPSHOT_BYTES)
    observed = read_lifecycle_snapshot(snapshot, parsed["lifecycle_kid"], parsed["lifecycle_pem"], parsed["issuer"],
                                       parsed["service_id"])
    # E823 Q6 d: every check runs before anything is saved. The store check is read-only and covers what the owner
    # bootstrap and bind-logins.sql would refuse (another deployment, chain or genesis manifest, a login bound
    # elsewhere); only then are the genesis and the bindings written, and only after both succeeded are the keys,
    # the configurations, the genesis manifest file and the state written.
    manifest = genesis_manifest(state, parsed["service_id"])
    manifest_sha256 = hashlib.sha256(manifest).hexdigest()
    ops = Operations(estate, state, runner, output=output)
    ops.require_store_admits(state["deployment_id"], state["chain_id"], manifest_sha256, observed["config_version"],
                             observed["lifetime"])
    ops.owner_bootstrap(state["deployment_id"], state["chain_id"], parsed["issuer"], parsed["service_id"],
                        manifest_sha256)
    ops.bind_logins(state["deployment_id"], state["chain_id"], observed["config_version"], observed["lifetime"])
    assertion_files = {}
    for kid, pem in sorted(parsed["assertion"].items()):
        estate.write("public/assertion-%s.pem" % kid, pem, 0o644, owner)
        assertion_files[kid] = "%s/public/assertion-%s.pem" % (estate.root, kid)
    estate.write("public/lifecycle-%s.pem" % parsed["lifecycle_kid"], parsed["lifecycle_pem"], 0o644, owner)
    api = estate.read_json("config/api.json")
    lifecycle = estate.read_json("config/lifecycle.json")
    ingest_cfg = estate.read_json("config/ingest.json")
    for doc in (api, lifecycle, ingest_cfg):
        doc["deployment"]["issuer"] = parsed["issuer"]
        doc["deployment"]["audience"] = parsed["service_id"]
    estate.write_json("config/ingest.json", ingest_cfg, 0o600, owner)
    api["public_key_files"] = assertion_files
    lifecycle["public_key_files"] = {parsed["lifecycle_kid"]: "%s/public/lifecycle-%s.pem"
                                     % (estate.root, parsed["lifecycle_kid"])}
    lifecycle["config_version"] = observed["config_version"]
    estate.write_json("config/api.json", api, 0o600, owner)
    estate.write_json("config/lifecycle.json", lifecycle, 0o600, owner)
    estate.write("genesis-manifest.json", manifest, 0o644)
    state.update(step="returned", service_id=parsed["service_id"], issuer=parsed["issuer"],
                 config_version=observed["config_version"], bound_minimum_lifetime=observed["lifetime"],
                 credential_reference=parsed["credential_reference"])
    if state["profile"] == "solo-compose":
        state["lifecycle_volume"] = args.lifecycle_volume
        estate.write(OVERLAY_FILE, render_overlay(estate.root, state), 0o644)
    save_state(estate, state)
    output.write("Return bundle applied for Service %s; the deployment is bootstrapped and its logins are bound "
                 "(config version %s, minimum lifetime %d s). Next: relaybrain install soak-lifecycle --estate %s\n"
                 % (parsed["service_id"], observed["config_version"], observed["lifetime"], estate.root))
    return state


def prepare_volumes(owner, *, data_root=DATA_MOUNT, socket_root=DIGEST_SOCKET_DIR,
                    codemap_sock_root=None, codemap_guardian_root=None,
                    codemap_mirrors_root=None, codemap_qdrant_root=None, chown=os.fchown):
    """A fresh named volume is a root-owned 0755 directory, which the PUID cannot write and the digest supervisor
    refuses as its socket directory. Run by init as root in a one-off relaybrain-api container that mounts both volumes
    and holds CAP_CHOWN only (no CAP_DAC_OVERRIDE): relaybrain-data gets cas/ and staging/, each PUID:PGID 0700, and its
    root PUID:PGID 0700 (document door section 11); relaybrain-digest-sock becomes the supervisor's DIGEST_UID 0711
    (design 7.3: the socket directory is owned by the supervisor's uid, mode 0711). Mode and owner are set through descriptors opened without following a link (the Estate pattern), the
    children first and the root last: root without CAP_DAC_OVERRIDE cannot enter the 0700 directory of another uid.
    Already prepared volumes are left as they are. Returns True when it changed anything."""
    socket_owner = (DIGEST_UID, DIGEST_GID)
    data, sock = real_root(data_root, "relaybrain-data volume"), real_root(socket_root, "digest socket volume")
    targets = [(data, 0o700, owner), (sock, 0o711, socket_owner)]
    if codemap_sock_root is not None:
        targets.append((real_root(codemap_sock_root, "codemap socket volume"), 0o711,
                        (CODEMAP_SUPERVISOR_UID, CODEMAP_SUPERVISOR_GID)))
    if codemap_guardian_root is not None:
        targets.append((real_root(codemap_guardian_root, "codemap guardian volume"), 0o750, owner))
    if codemap_mirrors_root is not None:
        targets.append((real_root(codemap_mirrors_root, "codemap mirrors volume"), 0o700, owner))
    if codemap_qdrant_root is not None:
        targets.append((real_root(codemap_qdrant_root, "codemap qdrant volume"), 0o700, owner))
    def done(path, mode, who):
        info = os.lstat(path)
        return (info.st_uid, info.st_gid) == tuple(who) and stat.S_IMODE(info.st_mode) == mode
    if all(done(path, mode, who) for path, mode, who in targets):
        return False
    volume = Estate(str(data), chown=chown)
    for rel in ("cas", "staging"):
        volume.ensure_dir(rel, 0o700, owner)
    for root, mode, who in targets:
        fd = open_nofollow(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            _require(stat.S_ISDIR(os.fstat(fd).st_mode), "not a directory: " + str(root))
            os.fchmod(fd, mode)
            chown(fd, *who)
        finally:
            os.close(fd)
    return True


def prepare_volumes_main(argv):
    """`python -I -m relaybrain.installer prepare-volumes --owner UID:GID` (Operations.prepare_volumes). Exit 3 on a
    refusal."""
    parser = argparse.ArgumentParser(prog="relaybrain-install prepare-volumes")
    parser.add_argument("--owner", required=True)
    parser.add_argument("--with-codemap", action="store_true")
    args = parser.parse_args(argv)
    match = re.fullmatch(r"([1-9][0-9]{0,9}):([1-9][0-9]{0,9})", args.owner)
    try:
        _require(match is not None, "--owner must be the service user's UID:GID (not root)")
        cm_kwargs = {}
        if args.with_codemap:
            cm_kwargs = {
                "codemap_sock_root": CODEMAP_WORKER_SOCKET_DIR,
                "codemap_guardian_root": CODEMAP_GUARDIAN_SOCKET_DIR,
                "codemap_mirrors_root": CODEMAP_MIRRORS_MOUNT,
                "codemap_qdrant_root": CODEMAP_QDRANT_MOUNT,
            }
        prepare_volumes((int(match.group(1)), int(match.group(2))), **cm_kwargs)
    except InstallerRefused as error:
        sys.stderr.write("relaybrain install prepare-volumes: refused: %s\n" % error)
        return 3
    return 0


def owner_bootstrap_main(argv):
    """Inside the API image (or the host venv) as PUID: the explicit owner bootstrap of docs/pg-deployment.md step 1
    (lifecycle.bootstrap and the chain genesis), as the migration owner.

    Owner ruling E823 Q6 d: the genesis is written only into a store that holds no deployment and no chain. A store
    holding ANY other deployment or chain head refuses, and so does this deployment and chain with another issuer,
    audience or genesis manifest: a re-run is refused, never skipped. Only a resumed run with exactly these values
    (an apply-return that stopped after this step) finds its own rows and writes nothing again. Exit 3 on a refusal,
    with nothing written."""
    import psycopg  # noqa: PLC0415
    from .foundation.postgres import final_access, lifecycle  # noqa: PLC0415
    from .foundation.postgres.deployment_config import read_password_file  # noqa: PLC0415
    parser = argparse.ArgumentParser(prog="relaybrain-install owner-bootstrap")
    for name in ("--conninfo", "--password-file", "--deployment", "--chain", "--issuer", "--audience",
                 "--manifest-sha256"):
        parser.add_argument(name, required=True)
    args = parser.parse_args(argv)
    password = read_password_file(args.password_file, "password file")
    try:
        _require(HEX64.fullmatch(args.manifest_sha256) is not None, "--manifest-sha256")
        with psycopg.connect(args.conninfo, password=password, autocommit=False) as connection:
            # Both helpers need an idle, non-autocommit connection: each read ends its own transaction first.
            deployments = connection.execute("SELECT id::text, issuer, audience FROM rb_authority.deployments"
                                             ).fetchall()
            heads = connection.execute("SELECT deployment_id::text, chain_id::text, "
                                       "encode(segment_manifest_sha256, 'hex') FROM rb_access.chain_heads").fetchall()
            connection.rollback()
            ours = (args.deployment, args.issuer, args.audience)
            _require(all(tuple(row) == ours for row in deployments),
                     "the store already holds a deployment (%s) that is not this one with this issuer and audience; "
                     "the genesis is written only into a store with no deployment" % ", ".join(r[0] for r in deployments))
            _require(all(tuple(row) == (args.deployment, args.chain, args.manifest_sha256) for row in heads),
                     "the store already holds a chain head (%s) that is not this chain with this genesis manifest; "
                     "a second genesis is never written" % ", ".join("%s/%s" % (r[0], r[1]) for r in heads))
            if not deployments:
                lifecycle.bootstrap(connection, args.deployment, args.issuer, args.audience)
            if not heads:
                final_access.register_synthetic_segment(connection, args.deployment, args.chain, args.manifest_sha256)
    except InstallerRefused as error:
        sys.stderr.write("relaybrain install owner-bootstrap: refused: %s; nothing was written\n" % error)
        return 3
    print(json.dumps({"ok": True, "deployment": args.deployment, "resumed": bool(deployments and heads)}))
    return 0


# ---------------------------------------------------------------------------------------------------- step 6a

def run_soak_lifecycle(args, *, estate, runner, output, probes=None, sleep=time.sleep):
    state = load_state(estate)
    require_step(state, "returned", "lifecycle-accepted")
    config = str(estate.root / "config")
    accept_auto = bool(getattr(args, "accept_measured_bounds", False))
    argv = ["lifecycle", "--api-config", config + "/api.json", "--lifecycle-config", config + "/lifecycle.json",
            "--out", config + "/lifecycle-measurement.json", "--accept"]
    if accept_auto:
        argv.append("--accept-measured-bounds")
    if args.duration is not None:
        argv += ["--duration", str(args.duration)]
    # The lifecycle login has CONNECTION LIMIT 1, held by the soak's consumer; the load runs as the API's native
    # login (timing_harness.live_lifecycle_soak), whose password file is mounted for this run only.
    harness(estate, state, runner, LIFECYCLE_SERVICE, argv, secrets=("native.pw",), interactive=not accept_auto)
    lifecycle_doc = estate.read_json("config/lifecycle.json")
    accepted = (lifecycle_doc.get("admission") or {}).get("minimum_lifetime")
    _require(accepted == state["bound_minimum_lifetime"],
             "the accepted minimum lifetime %r is not the one the lifecycle login is bound to (%d): rotate the "
             "login (docs/lifecycle-capabilities.md) before accepting another value"
             % (accepted, state["bound_minimum_lifetime"]))
    ops = Operations(estate, state, runner, output=output)
    if state["profile"] == "solo-compose":
        extra_services = [EMBEDDER_SERVICE] if (
            (state.get("embedder") or {}).get("mode") == "pinned"
            and (state.get("embedder") or {}).get("parity") == "passed"
        ) else []
        ops.compose("up", "--detach", "--no-deps", *solo_document_services(state), *extra_services,
                    LIFECYCLE_SERVICE, timeout=600)
        ops.wait_checkpoint(state["deployment_id"], sleep=sleep)
        ops.compose("up", "--detach", "--no-deps", API_SERVICE, timeout=600)
    else:
        replacements = {"RELAYBRAIN_DEV_PG_SERVICE_USER": str(state["puid"]),
                        "RELAYBRAIN_DEV_PG_SERVICE_GROUP": str(state["pgid"]),
                        "RELAYBRAIN_DEV_PG_VENV": state["venv"], "RELAYBRAIN_DEV_PG_ESTATE": str(estate.root)}
        lifecycle_unit = render_lifecycle_unit(
            state["source_dir"], {**state, "estate_root": str(estate.root)}, state["snapshot_file"])
        api_unit = render_unit(state["source_dir"], "relaybrain-pg-source.service", replacements)
        if state["daemon"] != cc.TIMESYNCD:
            api_unit = api_unit.replace(cc.TIMESYNCD.encode(), state["daemon"].encode())
        ops.install_unit(HOST_UNITS[1], lifecycle_unit)
        ops.wait_checkpoint(state["deployment_id"], sleep=sleep)
        ops.install_unit(HOST_UNITS[0], api_unit)
    state["step"] = "lifecycle-accepted"
    save_state(estate, state)
    output.write("Lifecycle checkpoint initialized; the lifecycle singleton and the API are started. Next: relaybrain "
                 "install verify --estate %s\n" % estate.root)
    return state


# ---------------------------------------------------------------------------------------------------- step 7: verify (B4)

def gateway_address(state, probes):
    found = probes.containers(state["core_project"], GATEWAY_SERVICE)
    _require(len(found) == 1, "expected one running %s container" % GATEWAY_SERVICE)
    networks = probes.inspect(found[0]).get("NetworkSettings", {}).get("Networks", {})
    _require(state["core_network"] in networks, "the gateway is not on the core's network")
    return networks[state["core_network"]]["IPAddress"]


def pinned_get(address, port, server_name, certificate_pem, path, bearer, *, timeout=5):
    """GET over TLS trusting exactly the registered certificate (no default store), with hostname verification."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=certificate_pem)
    with socket.create_connection((address, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=server_name) as tls:
            request = ("GET %s HTTP/1.1\r\nHost: %s:%d\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n"
                       % (path, server_name, port, bearer)).encode("ascii")
            tls.sendall(request)
            chunks = []
            while sum(map(len, chunks)) < 65536:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
    head, _, body = b"".join(chunks).partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1])
    try:
        return status, json.loads(body.decode("utf-8")) if body.strip() else {}
    except ValueError:
        return status, {"unparsed": True}


SMOKE_NOT_RUN = ("Smoke search: NOT RUN by the installer. /knowledge/search needs a caller assertion signed by the "
                 "core's assertion key, which the installer does not hold. Run one search from RelayHall on this "
                 "Service to complete DS §9.1 step 6.")


def solo_document_services(state):
    """Solo-Compose document pipeline services (DD-8): relaybrain-digest when digester is configured, plus
    relaybrain-ingest whenever profile == 'solo-compose'."""
    if state.get("profile") != "solo-compose":
        return []
    services = []
    if state.get("digester"):
        services.append(DIGEST_SERVICE)
    services.append(INGEST_SERVICE)
    return services


DOC_HEALTH_WAIT_CHECKS = 30


def verify_document_services(state, probes, *, sleep=time.sleep):
    """Inspect running and health state of Solo-Compose document services (DD-8). When a container defines a Docker
    healthcheck and is still 'starting', wait briefly for 'healthy'; never treat 'starting' or 'unhealthy' as ok."""
    report = {}
    for svc in solo_document_services(state):
        found = probes.containers(state["core_project"], svc)
        if len(found) != 1:
            report[svc] = {"ok": False, "running": False, "health": None, "containers": len(found)}
            continue
        cid = found[0]
        running = False
        health = None
        for attempt in range(DOC_HEALTH_WAIT_CHECKS):
            doc = probes.inspect(cid)
            st = (doc.get("State") or {}) if isinstance(doc, dict) else {}
            running = st.get("Running") is True
            health = (st.get("Health") or {}).get("Status") if isinstance(st.get("Health"), dict) else None
            if not running or health != "starting" or attempt + 1 == DOC_HEALTH_WAIT_CHECKS:
                break
            sleep(1)
        ok = bool(running and (health is None or health == "healthy"))
        report[svc] = {"ok": ok, "running": bool(running), "health": health}
    return report


VERIFY_READY_WAIT_SECONDS = 30.0
VERIFY_READY_INTERVAL_SECONDS = 1.0


def _gateway_ready(status, body):
    return status == 200 and type(body) is dict and body.get("ready") is True


def wait_gateway_ready(get, address, state, certificate, bearer, *, sleep=time.sleep, clock=time.monotonic,
                       wait_seconds=VERIFY_READY_WAIT_SECONDS, interval=VERIFY_READY_INTERVAL_SECONDS):
    """GET /healthz until ready, for at most `wait_seconds` (E1126): right after soak-lifecycle restarts the stack,
    relaybrain-api may still be binding its port and the gateway answers 502 (or the connection is refused) for a few
    seconds. Bounded both by attempts (wait_seconds / interval + 1) and by the monotonic clock; a transport error
    counts as not ready until the last attempt, which re-raises it. Returns (status, body, attempts)."""
    max_attempts = max(1, int(wait_seconds / interval) + 1) if interval > 0 else 1
    started = clock()
    attempt = 0
    while True:
        attempt += 1
        last = attempt >= max_attempts or clock() - started >= wait_seconds
        try:
            status, body = get(address, GATEWAY_PORT, state["endpoint_host"], certificate, "/healthz", bearer)
        except (OSError, ValueError, IndexError):
            if last:
                raise
            sleep(interval)
            continue
        if _gateway_ready(status, body) or last:
            return status, body, attempt
        sleep(interval)


def run_verify(args, *, estate, probes, output, get=pinned_get, sleep=time.sleep):
    state = load_state(estate)
    require_step(state, "lifecycle-accepted", "ready")
    bearer = estate.read("secrets/" + CHANNEL_SECRET_FILE).decode("ascii").strip()
    certificate = estate.read("tls/gateway.pem").decode("ascii")
    address = gateway_address(state, probes) if state["profile"] == "solo-compose" else "127.0.0.1"
    status, body, attempts = wait_gateway_ready(get, address, state, certificate, bearer, sleep=sleep)
    gateway_ready = _gateway_ready(status, body)
    doc_services = verify_document_services(state, probes, sleep=sleep)
    docs_ok = all(item["ok"] is True for item in doc_services.values())
    ready = gateway_ready and docs_ok
    output.write("Readiness (/healthz through the gateway, pinned certificate): HTTP %d %s\n"
                 % (status, json.dumps(body, sort_keys=True)))
    if attempts > 1:
        output.write("Readiness: %d attempt(s) within the %ds readiness window\n" % (attempts, int(VERIFY_READY_WAIT_SECONDS)))
    if doc_services:
        output.write("Document services: %s\n" % json.dumps(doc_services, sort_keys=True))
    output.write(SMOKE_NOT_RUN + "\n")
    if ready:
        state["step"] = "ready"
        save_state(estate, state)
    return {"ready": ready, "status": status, "body": body, "document_services": doc_services,
            "smoke_search": "not-run"}


# ---------------------------------------------------------------------------------------------------- embedder (DS §9.1 step 5)

def api_running(estate, state):
    """True once `soak-lifecycle` has started the API (and no N9 restore holds it in the denied posture): from then on
    every write of config/api.json must reach the running API by recreating it (Item 7 / E1126 Q2)."""
    return (state.get("step") in ("lifecycle-accepted", "ready") and not state.get("restore_denied")
            and not is_restore_denied(estate.root))


def recreate_api(estate, state, runner, output):
    """Item 7 / E1126 Q2: config/api.json reaches relaybrain-api as a single-file bind mount
    (render_overlay), and Estate.write_json replaces the file atomically (a new inode). A running container keeps the
    inode it was started with, so it never sees a later write (found by the E1126 round-2 clean-room drill: the API
    stayed on the pre-`embedder --keyword-only` inode with no drivers). Every installer step that writes api.json while
    the API runs therefore recreates the API container (solo-compose: `up --force-recreate`, which re-resolves the bind
    mount) or restarts its unit (host-units: the process reads the file once at start). Before `soak-lifecycle` the API
    is not running and nothing is done: soak-lifecycle starts it on the current file. Returns True when it acted."""
    if runner is None or not api_running(estate, state):
        return False
    if state.get("profile") == "solo-compose":
        Operations(estate, state, runner, output=output).compose(
            "up", "--detach", "--no-deps", "--force-recreate", API_SERVICE, timeout=600)
    else:
        # An adopted (hand-built) estate names its own API unit (`embedder --adopt --api-unit`).
        runner(["systemctl", "try-restart", state.get("api_unit") or HOST_UNITS[0]], timeout=120)
    output.write("%s recreated on the new config/api.json.\n" % API_SERVICE)
    return True


def _cert_covers_names(pem_bytes, names):
    """Verify an existing X.509 PEM certificate includes every expected DNS/IP SAN."""
    try:
        cert = x509.load_pem_x509_certificate(pem_bytes)
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except Exception:
        return False
    dns = set(san.get_values_for_type(x509.DNSName))
    ips = {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
    for name in names:
        try:
            ip_norm = str(ipaddress.ip_address(name))
        except ValueError:
            if name not in dns:
                return False
        else:
            if ip_norm not in ips:
                return False
    return True


def _ensure_embedder_credentials(estate, owner, *, names):
    """Create the internal embedder TLS CA/cert and Bearer token if absent (PUID:PGID owned, never echoed)."""
    estate.ensure_dir("secrets", 0o700, owner)
    estate.ensure_dir("public", 0o755, owner)
    estate.ensure_dir("tls", 0o755, owner)
    sec_rel = "secrets/" + EMBEDDER_SECRET_FILE
    if not os.path.lexists(estate.path(sec_rel)):
        estate.write(sec_rel, (new_token() + "\n").encode("ascii"), 0o600, owner)
    else:
        estate.own(sec_rel, 0o600, owner)
    have_files = (
        os.path.lexists(estate.path(EMBEDDER_CA_FILE))
        and os.path.lexists(estate.path(EMBEDDER_CERT_FILE))
        and os.path.lexists(estate.path(EMBEDDER_KEY_FILE))
    )
    san_ok = have_files and _cert_covers_names(estate.read(EMBEDDER_CERT_FILE), names)
    if not (have_files and san_ok):
        tls = make_pg_tls(list(names))
        estate.write(EMBEDDER_CA_FILE, tls["ca"], 0o644, owner)
        estate.write(EMBEDDER_CERT_FILE, tls["server"], 0o644, owner)
        estate.write(EMBEDDER_KEY_FILE, tls["server_key"], 0o600, owner)
    else:
        estate.own(EMBEDDER_CA_FILE, 0o644, owner)
        estate.own(EMBEDDER_CERT_FILE, 0o644, owner)
        estate.own(EMBEDDER_KEY_FILE, 0o600, owner)


def with_vector_driver(drivers, vector):
    """The driver list with `vector` in place of the keyword-only (or an earlier vector) entry and every other entry
    kept where it was: [lexical, keyword-only] -> [lexical, vector] (a fresh install, as before), and a hand-built
    estate's [lexical, kf] -> [lexical, vector, kf] (stand-alone design v0.2 act A: the vector driver goes in BESIDE the
    Fabric driver; dropping kf here would move production's notes and statistics off the Fabric unannounced)."""
    if type(drivers) is not list or not drivers:
        return [{"type": "lexical"}, vector]
    kinds = [d.get("type") if type(d) is dict else None for d in drivers]
    out = []
    if any(k in ("vector", "keyword-only") for k in kinds):
        placed = False
        for d, k in zip(drivers, kinds):
            if k in ("vector", "keyword-only"):
                if not placed:
                    out.append(vector)
                    placed = True
                continue
            out.append(d)
        return out
    if "lexical" not in kinds:
        return [{"type": "lexical"}, vector] + list(drivers)
    for d, k in zip(drivers, kinds):
        out.append(d)
        if k == "lexical" and vector not in out:
            out.append(vector)
    return out


def _update_api_embedder(estate, state, owner, *, endpoint=None, profile=None, model_id=None,
                         ca_file=None, api_key_file=None, enabled=False):
    if not os.path.lexists(estate.path("config/api.json")):
        return
    api_cfg = estate.read_json("config/api.json")
    if enabled and endpoint:
        emb = {
            "endpoint": endpoint,
            "profile": profile or embedding_models.BGE_M3_1024,
            "pooling": "cls",
            "timeout_seconds": 2.0,
            **({"model_id": model_id} if model_id else {}),
        }
        if ca_file:
            emb["ca_file"] = ca_file
        if api_key_file:
            emb["api_key_file"] = api_key_file
        api_cfg["embedder"] = emb
        api_cfg["drivers"] = with_vector_driver(
            api_cfg.get("drivers"), {"type": "vector", "embedder_url": endpoint, "timeout_seconds": 2.0})
    else:
        api_cfg.pop("embedder", None)
        # E1126: keyword-only keeps the explicit semantic fallback leg, so a meaning search answers
        # retrieval.status "partial" + fallback {"mode": "keyword", "reason": "embedder_disabled"} (E1121).
        api_cfg["drivers"] = [{"type": "lexical"}, {"type": "keyword-only"}]
    estate.write_json("config/api.json", api_cfg, 0o600, owner)


def _ingest_rel(state):
    """The ingest configuration inside the estate: config/ingest.json, or the one an adopted estate named."""
    return state.get("ingest_config") or "config/ingest.json"


def _update_ingest_embedding(estate, owner, *, profile=None, ca_file=None, api_key_file=None, enabled=False,
                             rel="config/ingest.json"):
    if not os.path.lexists(estate.path(rel)):
        return
    ingest_cfg = estate.read_json(rel)
    if enabled and profile and ca_file and api_key_file:
        ingest_cfg["embedding"] = {
            "model": profile,
            "secret_files": {EMBEDDER_SECRET_REF: api_key_file},
            "ca_file": ca_file,
        }
    else:
        ingest_cfg.pop("embedding", None)
    estate.write_json(rel, ingest_cfg, 0o600, owner)


def recreate_ingest(estate, state, runner, output):
    """Recreate relaybrain-ingest after config/ingest.json changes while running (single-file bind mount). An adopted
    host-units estate restarts the ingest unit it named (`embedder --adopt --ingest-unit`): that process reads its
    configuration once at start, like the API."""
    if runner is None or not api_running(estate, state):
        return False
    if state.get("profile") != "solo-compose":
        if not state.get("ingest_unit"):
            return False
        runner(["systemctl", "try-restart", state["ingest_unit"]], timeout=120)
        output.write("%s restarted on the new ingest configuration.\n" % state["ingest_unit"])
        return True
    Operations(estate, state, runner, output=output).compose(
        "up", "--detach", "--no-deps", "--force-recreate", INGEST_SERVICE, timeout=600)
    output.write("%s recreated on the new config/ingest.json.\n" % INGEST_SERVICE)
    return True


def _activate_embedder_in_store(estate, state, runner, output, *, endpoint_base):
    """Verify the running embedder over TLS+Bearer, register provider config, create & activate vector index."""
    ops = Operations(estate, state, runner, output=output)
    is_solo = state.get("profile") == "solo-compose"
    pin_path = str(estate.root / "models" / "pin.json")
    args = [
        "activate-embedder",
        "--ingest-config", "/run/relaybrain/config.json" if is_solo else str(estate.path(_ingest_rel(state))),
        "--pin", pin_path,
        "--endpoint", endpoint_base,
        "--ca-file", str(estate.root / EMBEDDER_CA_FILE),
        "--secret-file", str(estate.root / "secrets" / EMBEDDER_SECRET_FILE),
        "--secret-ref", EMBEDDER_SECRET_REF,
    ]
    if is_solo:
        out = ops.compose(
            "run", "--rm", "--no-deps",
            *ops.secret_volume("ingest.pw", EMBEDDER_SECRET_FILE),
            "--volume", "%s:%s:ro" % (pin_path, pin_path),
            "--entrypoint", "python", INGEST_SERVICE, "-I", "-m", "relaybrain.installer",
            *args, timeout=600,
        )
    else:
        out = runner([state["venv"] + "/bin/python", "-I", "-m", "relaybrain.installer", *args],
                     user=ops.owner(), timeout=600)
    result = parse_json(out.strip().splitlines()[-1] if out.strip() else b"{}", "activate-embedder output")
    _require(result.get("ok") is True, "vector index activation did not succeed")
    return result


def _activate_embedder_with_conn(conn, *, deployment_id, cas_root, pin, endpoint_base, ca_file, secret_file,
                                 secret_ref, wait_seconds=180):
    """Register the embedder provider, probe it over TLS+Bearer, create the vector generation + partial HNSW index,
    project any existing live notes/indexed documents, and activate the generation head."""
    from . import ingest as ingest_mod  # noqa: PLC0415
    from .foundation import blobstore, chunker, egress, embedder as emb_mod, parser as parser_mod  # noqa: PLC0415
    from .foundation.postgres import (  # noqa: PLC0415
        deployment_config as dc_mod,
        projections,
        provider_registry,
        publication,
        reembedding,
    )
    from .foundation.postgres.transaction_bridge import SETUP, _Transaction  # noqa: PLC0415

    token = dc_mod.read_password_file(secret_file, "embedder secret file")
    provider_cfg = embedding_models.config_from_pin(
        pin, endpoint_identity=endpoint_base, secret_ref=secret_ref,
        egress_policy="explicit-approved", activation="fixture",
    )
    ctx = emb_mod.tls_context(ca_file=ca_file)
    disclosure = egress.probe_disclosure(provider_cfg)
    writer = blobstore.CasWriter(cas_root)
    blobs = reembedding.CasBlobs(writer)
    templates = pin.model_profile.templates
    resolve = lambda ref: token if ref == secret_ref else (_ for _ in ()).throw(LookupError("unknown ref"))

    def run_tx(body):
        with conn.transaction():
            cur = conn.cursor()
            for st in SETUP:
                cur.execute(st)
            return body(_Transaction(cur))

    pref = run_tx(lambda tx: provider_registry.register(tx, deployment_id, provider_cfg))
    deadline = time.monotonic() + max(10, wait_seconds)
    while True:
        try:
            adapter = run_tx(lambda tx: emb_mod.Embedder.for_registered(
                tx, deployment_id, pref.config_digest, templates=templates,
                resolve_secret=resolve, context=ctx, probe_only=True))
            dims = adapter.probe(disclosure)
            _require(dims == pin.model_profile.dimensions, "embedder dimension mismatch")
            break
        except emb_mod.EmbedderError as err:
            if not err.retryable and not isinstance(
                err, (emb_mod.EndpointUnreachable, emb_mod.ProviderServerError, emb_mod.ProviderBusy),
            ):
                raise
            if time.monotonic() >= deadline:
                raise InstallerRefused("embedder probe timed out (%s)" % err.reason) from None
            time.sleep(2.0)

    gen_id = str(uuid.uuid5(
        uuid.NAMESPACE_URL,
        "relaybrain-generation:%s:%s:%s:%s" % (
            deployment_id, pref.config_digest, parser_mod.PARSER_SPEC, chunker.CHUNKER_SPEC,
        ),
    ))
    existing_head = run_tx(lambda tx: tx.execute(
        "SELECT h.generation_id::text, h.publication_epoch, g.embedding_fingerprint, g.parser_spec, g.chunker_spec"
        " FROM rb_model.generation_heads h JOIN rb_model.processing_generations g"
        " ON g.deployment_id=h.deployment_id AND g.id=h.generation_id WHERE h.deployment_id=%s",
        (deployment_id,),
    ).fetchone())
    if (existing_head is not None
            and str(existing_head["embedding_fingerprint"]) == pref.fingerprint
            and str(existing_head["parser_spec"]) == parser_mod.PARSER_SPEC
            and str(existing_head["chunker_spec"]) == chunker.CHUNKER_SPEC):
        active_id = str(existing_head["generation_id"])
        epoch = int(existing_head["publication_epoch"])
        idx_name = run_tx(lambda tx: projections.ensure_index(tx, deployment_id, active_id))
        pipeline = publication.Pipeline(conn, deployment_id, cas_writer=writer, blobs=blobs,
                                        templates=templates, resolve_secret=resolve, context=ctx)
        nw = ingest_mod.NoteIndexWorker(conn, deployment_id, cas_root=cas_root, pipeline=pipeline)
        nw.reconcile()
        nw.backfill_indexed_documents()
        return {"ok": True, "generation_id": active_id, "epoch": epoch,
                "index": "rb_model." + idx_name, "already_active": True}

    spec = {
        "id": gen_id,
        "parser_spec": parser_mod.PARSER_SPEC,
        "chunker_spec": chunker.CHUNKER_SPEC,
        "provider_config_id": pref.config_digest,
        "embedding_fingerprint": pref.fingerprint,
        "dimensions": pin.model_profile.dimensions,
        "metric": pin.model_profile.metric,
    }
    act = reembedding.OperatorAct("relaybrain-installer", disclosure)
    run_tx(lambda tx: reembedding.begin(tx, deployment_id, spec, act))

    class _CasReader:
        def read(self, dep_id, chunk):
            return None

    reemb = reembedding.Reembedding(
        conn, deployment_id, gen_id, templates=templates, resolve_secret=resolve,
        reader=_CasReader(), blobs=blobs, cas_writer=writer, context=ctx,
    )
    idx_name = reemb.prepare_index()
    if existing_head is not None:
        reemb.seed_chunks()
    pipeline = publication.Pipeline(conn, deployment_id, cas_writer=writer, blobs=blobs,
                                    templates=templates, resolve_secret=resolve, context=ctx)
    nw = ingest_mod.NoteIndexWorker(conn, deployment_id, cas_root=cas_root, pipeline=pipeline)
    nw.reconcile()
    nw.backfill_indexed_documents()
    expected_epoch = 0 if existing_head is None else int(existing_head["publication_epoch"])
    head = reemb.flip(expected_epoch)
    return {"ok": True, "generation_id": head.generation_id, "epoch": head.publication_epoch,
            "index": "rb_model." + idx_name, "already_active": False}


def activate_embedder_main(argv):
    """Inside INGEST_SERVICE (or host venv) as PUID: wait for the TLS embedder probe, register provider config,
    create the generation and partial HNSW index, project any existing content, and activate the head."""
    import psycopg  # noqa: PLC0415
    from .foundation.postgres import deployment_config as dc_mod  # noqa: PLC0415

    parser = argparse.ArgumentParser(prog="relaybrain-install activate-embedder")
    for name in ("--ingest-config", "--pin", "--endpoint", "--ca-file", "--secret-file", "--secret-ref"):
        parser.add_argument(name, required=True)
    parser.add_argument("--wait-seconds", type=int, default=180)
    args = parser.parse_args(argv)
    try:
        icfg = dc_mod.load_ingest_config(args.ingest_config)
        pin = embedding_models.load_pin(args.pin)
        with psycopg.connect(icfg.conninfo, autocommit=False) as conn:
            result = _activate_embedder_with_conn(
                conn, deployment_id=icfg.deployment.id, cas_root=icfg.cas, pin=pin,
                endpoint_base=args.endpoint, ca_file=args.ca_file, secret_file=args.secret_file,
                secret_ref=args.secret_ref, wait_seconds=args.wait_seconds,
            )
        print(json.dumps(result))
        return 0
    except InstallerRefused as error:
        sys.stderr.write("relaybrain install activate-embedder: refused: %s\n" % error)
        return 3
    except Exception as error:
        sys.stderr.write("relaybrain install activate-embedder: failed: %s: %s\n" % (type(error).__name__, error))
        return 1


# The host unit of the embedder on a host-units estate (stand-alone design v0.2 §5.1, slice S1). The checked-in
# deployment/embedder/relaybrain-embedder.service is exactly this text (tests/test_installer.py binds the two);
# `embedder` renders it into the estate (EMBEDDER_UNIT_RENDERED) and the operator installs it: a new unit on a host is
# the operator's act. It runs the llama.cpp image pinned by digest (the one Solo-Compose runs and the SBOM names), as
# the estate's PUID:PGID, published on loopback only, TLS and Bearer from the estate, CPU only, threads capped.
EMBEDDER_UNIT_TEXT = """\
# relaybrain-embedder, host-units shape (stand-alone design v0.2 section 5.1, slice S1): bge-m3 Q8_0 on llama.cpp,
# CPU only, local hardware only. `relaybrain install embedder` renders this template into the estate
# (units/relaybrain-embedder.service); installing and enabling it is the operator's act. Upper-case RELAYBRAIN_ tokens
# are placeholders. The image is the pinned llama.cpp digest (pull it first: --pull never refuses anything else).
# The port is published on 127.0.0.1 only; TLS and the Bearer key are the estate's own files, read-only.
[Unit]
Description=RelayBrain embedder (llama.cpp llama-server, CPU, loopback TLS and Bearer)
After=docker.service network-online.target
Requires=docker.service

[Service]
Type=simple
ExecStartPre=-/usr/bin/docker rm --force relaybrain-embedder
ExecStart=/usr/bin/docker run --rm --name relaybrain-embedder --pull never \\
  --user RELAYBRAIN_PUID:RELAYBRAIN_PGID --read-only --cap-drop ALL --security-opt no-new-privileges \\
  --publish 127.0.0.1:RELAYBRAIN_EMBEDDER_PORT:RELAYBRAIN_EMBEDDER_PORT \\
  --health-cmd="curl -sf --cacert /run/relaybrain-embedder/server.pem https://127.0.0.1:RELAYBRAIN_EMBEDDER_PORT/health || exit 1" \\
  --health-interval=30s --health-timeout=5s --health-retries=3 --health-start-period=10s \\
  --cpus RELAYBRAIN_EMBEDDER_THREADS --memory 2g --pids-limit 64 \\
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \\
  --volume RELAYBRAIN_EMBEDDER_WEIGHTS:/models/model.gguf:ro \\
  --volume RELAYBRAIN_ESTATE/tls/embedder.pem:/run/relaybrain-embedder/server.pem:ro \\
  --volume RELAYBRAIN_ESTATE/tls/embedder-key.pem:/run/relaybrain-embedder/server-key.pem:ro \\
  --volume RELAYBRAIN_ESTATE/secrets/embedder.pw:/run/relaybrain-embedder/api-key:ro \\
  RELAYBRAIN_LLAMACPP_IMAGE \\
  --model /models/model.gguf --embeddings --pooling cls --host 0.0.0.0 --port RELAYBRAIN_EMBEDDER_PORT \\
  --ctx-size 2048 --batch-size 2048 --ubatch-size 2048 --threads RELAYBRAIN_EMBEDDER_THREADS \\
  --ssl-cert-file /run/relaybrain-embedder/server.pem --ssl-key-file /run/relaybrain-embedder/server-key.pem \\
  --api-key-file /run/relaybrain-embedder/api-key
ExecStop=/usr/bin/docker stop --time 10 relaybrain-embedder
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
"""
_UNIT_VALUE = re.compile(r"[A-Za-z0-9/._:@=-]{1,512}")


def _validate_embedder_port(raw):
    """Return a validated TCP port (1..65535), defaulting to EMBEDDER_PORT when omitted."""
    port = EMBEDDER_PORT if raw is None else raw
    _require(type(port) is int and not isinstance(port, bool) and 1 <= port <= 65535,
             "--embedder-port must be a whole number from 1 to 65535")
    return port


_GPU_DEVICE_VALUE = re.compile(r"[A-Za-z0-9:._-]{1,64}")


INGEST_HARDWARE_PROFILES = ("cpu", "cuda", "remote-api")


def load_ingest_template(profile, *, source_dir=None, overrides=None):
    """Load parameterized ingest.{cpu,cuda,remote-api}.template.json cleanly (source tree or packaged wheel data)."""
    _require(profile in INGEST_HARDWARE_PROFILES, "hardware profile must be one of %s" % ", ".join(INGEST_HARDWARE_PROFILES))
    filename = "ingest.%s.template.json" % profile
    if source_dir is not None:
        tpl_path = Path(source_dir) / "deployment" / "templates" / filename
        doc = parse_json(read_regular(str(tpl_path), MAX_JSON_BYTES), "ingest hardware template")
    else:
        repo_tpl = Path(__file__).resolve().parents[2] / "deployment" / "templates" / filename
        if repo_tpl.exists() or repo_tpl.is_symlink():
            doc = parse_json(read_regular(str(repo_tpl), MAX_JSON_BYTES), "ingest hardware template")
        else:
            from importlib.resources import files
            pkg_tpl = files("relaybrain").joinpath("templates", filename)
            raw = pkg_tpl.read_bytes() if hasattr(pkg_tpl, "read_bytes") else read_regular(str(pkg_tpl), MAX_JSON_BYTES)
            doc = parse_json(raw, "ingest hardware template")
    _require(type(doc) is dict, "ingest template must be a JSON object")
    if overrides is not None:
        _require(type(overrides) is dict, "template overrides must be a JSON object")
        for section, vals in overrides.items():
            if type(vals) is dict and type(doc.get(section)) is dict:
                merged = dict(doc[section])
                merged.update(vals)
                doc[section] = merged
            else:
                doc[section] = vals
    return doc


def _validate_embedder_hardware(
    *,
    threads=EMBEDDER_DEFAULT_THREADS,
    accelerator="cpu",
    gpu_device=None,
    gpu_layers=None,
    image=None,
    start_period_seconds=None,
    memory=None,
):
    """Validate CPU/CUDA runtime overrides symmetrically for both host-units and solo-compose."""
    _require(type(threads) is int and not isinstance(threads, bool) and 1 <= threads <= 64,
             "--threads must be a whole number from 1 to 64")
    _require(accelerator in ("cpu", "cuda"), "--accelerator must be 'cpu' or 'cuda'")
    if gpu_device is not None:
        _require(type(gpu_device) is str and _GPU_DEVICE_VALUE.fullmatch(gpu_device) is not None,
                 "--gpu-device has invalid characters")
    if gpu_layers is not None:
        _require(type(gpu_layers) is int and not isinstance(gpu_layers, bool) and 0 <= gpu_layers <= 999,
                 "--gpu-layers must be a whole number from 0 to 999")
    if start_period_seconds is not None:
        _require(type(start_period_seconds) is int and not isinstance(start_period_seconds, bool)
                 and 5 <= start_period_seconds <= 300,
                 "--start-period-seconds must be a whole number from 5 to 300")
    if memory is not None:
        _require(type(memory) is str and re.fullmatch(r"[1-9][0-9]{0,4}[mg]", memory) is not None,
                 "embedder memory must look like '2g' or '4096m'")
    if image is not None:
        _require(type(image) is str and _UNIT_VALUE.fullmatch(image) is not None,
                 "--embedder-image has invalid characters")
    return {
        "accelerator": accelerator,
        "threads": threads,
        "gpu_device": gpu_device,
        "gpu_layers": gpu_layers,
        "image": image,
        "start_period_seconds": start_period_seconds,
        "memory": memory,
    }


def render_embedder_unit(
    estate_root,
    state,
    *,
    threads=EMBEDDER_DEFAULT_THREADS,
    port=None,
    accelerator="cpu",
    gpu_device=None,
    gpu_layers=None,
    image=None,
    start_period_seconds=None,
    memory=None,
):
    """The embedder unit for this estate: every placeholder replaced by a value that cannot break the unit's line
    (a plain path or digest: no whitespace, quote, backslash or `%`), or a named refusal."""
    _validate_embedder_hardware(
        threads=threads, accelerator=accelerator, gpu_device=gpu_device, gpu_layers=gpu_layers,
        image=image, start_period_seconds=start_period_seconds, memory=memory,
    )

    resolved_port = _validate_embedder_port(state.get("embedder_port", EMBEDDER_PORT) if port is None else port)
    weights = (state.get("embedder") or {}).get("weights")
    resolved_image = image if image is not None else (state.get("images") or {}).get("llamacpp", LLAMACPP_IMAGE)
    values = {
        "RELAYBRAIN_EMBEDDER_WEIGHTS": weights,
        "RELAYBRAIN_ESTATE": str(estate_root),
        "RELAYBRAIN_LLAMACPP_IMAGE": resolved_image,
        "RELAYBRAIN_PUID": str(state["puid"]),
        "RELAYBRAIN_PGID": str(state["pgid"]),
        "RELAYBRAIN_EMBEDDER_PORT": str(resolved_port),
        "RELAYBRAIN_EMBEDDER_THREADS": str(threads),
    }
    for name, value in values.items():
        _require(type(value) is str and _UNIT_VALUE.fullmatch(value) is not None,
                 "the embedder unit cannot carry %s %r" % (name, value))
    text = EMBEDDER_UNIT_TEXT
    for name in sorted(values, key=len, reverse=True):
        text = text.replace(name, values[name])
    _require(re.search(r"RELAYBRAIN_[A-Z_]+", text) is None, "an embedder unit placeholder was left unreplaced")
    if accelerator == "cuda":
        dev = gpu_device if gpu_device is not None else "0"
        layers = 99 if gpu_layers is None else gpu_layers
        sp = 75 if start_period_seconds is None else start_period_seconds
        mem = memory if memory is not None else "4g"
        text = text.replace(
            "--user ",
            f"--gpus device={dev} \\\n  --user ",
            1,
        )
        text = text.replace("--health-start-period=10s", f"--health-start-period={sp}s", 1)
        text = text.replace("--memory 2g", f"--memory {mem}", 1)
        text = text.replace(
            f"--threads {threads} ",
            f"--threads {threads} --n-gpu-layers {layers} ",
            1,
        )
    elif start_period_seconds is not None or memory is not None:
        if start_period_seconds is not None:
            text = text.replace("--health-start-period=10s", f"--health-start-period={start_period_seconds}s", 1)
        if memory is not None:
            text = text.replace("--memory 2g", f"--memory {memory}", 1)
    return text


def _adopted_json(estate, rel):
    """One configuration file of a hand-built estate, verified before anything reads it: a regular file reached through
    no symbolic link, writable by its owner only, holding one JSON object. Returns (document, (uid, gid))."""
    target = estate.path(rel)
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        raise InstallerRefused("--adopt: %s is missing from the estate" % rel) from None
    _require(stat.S_ISREG(info.st_mode), "--adopt: %s is not a regular file" % rel)
    _require(not info.st_mode & 0o022, "--adopt: %s is group- or other-writable" % rel)
    doc = estate.read_json(rel)
    _require(type(doc) is dict, "--adopt: %s is not a JSON object" % rel)
    return doc, (info.st_uid, info.st_gid)


def _uuid_text(value):
    try:
        return type(value) is str and str(uuid.UUID(value)) == value.lower()
    except ValueError:
        return False


def adopt_estate(args, *, estate):
    """`embedder --adopt` (stand-alone design v0.2 G4, slice S1): the facts the embedder step needs, read from a
    hand-built host-units estate that has no install-state.json, each one verified or refused by name. Nothing is
    written here. The database, logins, governor and kf blocks of config/api.json are only read; the embedder step
    later changes exactly `embedder` and `drivers` in it and `embedding` in the ingest configuration."""
    _require(not os.path.lexists(estate.entry(STATE_FILE)),
             "--adopt is for a hand-built estate; this one has %s: run `relaybrain install embedder` without --adopt"
             % STATE_FILE)
    _require(not is_restore_denied(estate.root), "--adopt: a restore holds this estate in the denied posture")
    _require(not getattr(args, "keyword_only", False),
             "--adopt turns the pinned embedder on; --keyword-only is not an adoption")
    units = {}
    for flag, value in (("--api-unit", getattr(args, "api_unit", None)), ("--ingest-unit", getattr(args, "ingest_unit", None)),
                        ("--embedder-unit", getattr(args, "embedder_unit", None))):
        if flag == "--embedder-unit" and value is None:
            continue
        _require(type(value) is str and UNIT_NAME.fullmatch(value) is not None,
                 "--adopt needs %s naming a systemd .service unit" % flag)
        units[flag] = value
    _require(len(set(units.values())) == len(units), "--adopt: the API, ingest and embedder units must be three units")
    ingest_rel = getattr(args, "ingest_config", None) or "config/ingest.json"
    _clean_relative(ingest_rel)
    _require(ingest_rel != "config/api.json", "--adopt: the ingest configuration cannot be config/api.json")
    api, owner = _adopted_json(estate, "config/api.json")
    ingest, ingest_owner = _adopted_json(estate, ingest_rel)
    _require(owner == ingest_owner, "--adopt: config/api.json and %s belong to different accounts" % ingest_rel)
    _require(owner[0] != 0, "--adopt: config/api.json belongs to root, so the services' account cannot be read from it")
    _require(api.get("schema_version") == 1, "--adopt: config/api.json schema_version is not 1")
    _require(ingest.get("schema_version") == 1, "--adopt: %s schema_version is not 1" % ingest_rel)
    deployment = (api.get("deployment") or {}).get("id") if type(api.get("deployment")) is dict else None
    _require(_uuid_text(deployment), "--adopt: config/api.json has no deployment id")
    ingest_dep = ingest.get("deployment")
    _require(type(ingest_dep) is dict and ingest_dep.get("id") == deployment,
             "--adopt: %s names another deployment than config/api.json" % ingest_rel)
    _require(type(api.get("database")) is dict, "--adopt: config/api.json has no database block")
    _require(type(ingest.get("database")) is dict, "--adopt: %s has no database block" % ingest_rel)
    cas = api.get("cas")
    _require(type(cas) is str and cas.startswith("/") and ingest.get("cas") == cas,
             "--adopt: config/api.json and %s do not name the same content store" % ingest_rel)
    drivers = api.get("drivers")
    _require(type(drivers) is list and drivers and all(type(d) is dict and d.get("type") in ADOPT_DRIVER_TYPES
                                                       for d in drivers),
             "--adopt: config/api.json drivers must be a list of %s entries" % "/".join(ADOPT_DRIVER_TYPES))
    _require([d["type"] for d in drivers].count("lexical") == 1, "--adopt: config/api.json needs one lexical driver")
    port = _validate_embedder_port(getattr(args, "embedder_port", None))
    endpoint = "https://127.0.0.1:%d/v1/embeddings" % port
    existing = api.get("embedder")
    _require(existing is None or (type(existing) is dict and existing.get("endpoint") == endpoint),
             "--adopt: config/api.json already names another embedder")
    existing_ingest = ingest.get("embedding")
    _require(existing_ingest is None or (type(existing_ingest) is dict
                                         and existing_ingest.get("ca_file") == str(estate.root / EMBEDDER_CA_FILE)),
             "--adopt: %s already names another embedding provider" % ingest_rel)
    venv = check_venv(getattr(args, "venv", None) or sys.prefix)
    state = {"schema_version": 1, "profile": "host-units", "step": "ready", "adopted": True,
             "puid": owner[0], "pgid": owner[1], "venv": venv, "deployment_id": deployment,
             "api_unit": units["--api-unit"], "ingest_unit": units["--ingest-unit"],
             "embedder_unit": units.get("--embedder-unit"), "ingest_config": ingest_rel,
             "embedder_port": port}
    if os.path.lexists(estate.entry(ADOPTION_FILE)):
        previous = estate.read_json(ADOPTION_FILE)
        if type(previous) is dict and type(previous.get("embedder")) is dict:
            state["embedder"] = previous["embedder"]
    return state


def _adopt_backup(estate, rel, owner):
    """The configuration as it was before the first adopted write, kept beside it (the act-A way back). A later run
    never replaces it: the first copy is the one that predates the embedder."""
    backup = rel + ADOPT_BACKUP_SUFFIX
    if not os.path.lexists(estate.entry(backup)):
        estate.write(backup, estate.read(rel), 0o600, owner)


def run_embedder(args, *, estate, output, input_fn=input, fetch=None, parity_fn=None, runner=None):
    adopted = bool(getattr(args, "adopt", False))
    if adopted:
        state = adopt_estate(args, estate=estate)

        def persist(st):
            estate.write_json(ADOPTION_FILE, st, 0o600)
    else:
        for flag in ("api_unit", "ingest_unit", "embedder_unit", "ingest_config", "venv", "embedder_port"):
            _require(getattr(args, flag, None) is None, "--%s is used only with --adopt" % flag.replace("_", "-"))
        state = load_state(estate)

        def persist(st):
            save_state(estate, st)
    owner = (state["puid"], state["pgid"])
    if args.keyword_only:
        state["embedder"] = {"mode": "keyword-only"}
        _update_api_embedder(estate, state, owner, enabled=False)
        _update_ingest_embedding(estate, owner, enabled=False, rel=_ingest_rel(state))
        if state.get("profile") == "solo-compose":
            estate.write(OVERLAY_FILE, render_overlay(estate.root, state), 0o644)
        persist(state)
        recreate_api(estate, state, runner, output)
        recreate_ingest(estate, state, runner, output)
        output.write("Embedder: none (keyword search only).\n")
        return state["embedder"]
    is_default_pin = args.pin is None
    if args.pin is not None:
        pin_bytes = read_regular(os.path.abspath(args.pin), 65536)
        pin_doc = parse_json(pin_bytes, "pin")
    else:
        pin_doc = embedding_models.DEFAULT_BGE_M3_PIN_DOCUMENT
        pin_bytes = (json.dumps(pin_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    pin = embedding_models.parse_pin(pin_doc)
    estate.ensure_dir("models", 0o750, owner)
    rel = "models/%s.%s" % (pin.weights_sha256, pin.weights_format)
    target = estate.path(rel)
    part = estate.entry(rel + ".part")
    clear_entry(part)
    reused_existing = False
    if args.weights is not None:
        source = os.path.abspath(args.weights)
        embedding_models.verify_weights(source, pin)
        copy_exclusive(source, part)
        acceptance = "imported from a local path"
    else:
        _require(args.download, "--weights or --download is required")
        terms = list(pin.licence_terms)
        output.write("Download %s (%d bytes, sha256 %s)\nfrom %s\nLicence terms: %s\n" % (
            pin.model_id, pin.weights_size_bytes, pin.weights_sha256, pin.weights_source,
            "; ".join("%s <%s>" % (t, LICENCE_LINKS.get(t, "see the model card")) for t in terms)))
        if getattr(args, "accept_licence", False):
            output.write("Accepted licence terms with --accept-licence.\n")
            acceptance = "accepted %s via --accept-licence at %s" % (", ".join(terms),
                                                                      datetime.now(timezone.utc).isoformat())
        else:
            _require(input_fn is not None, "accepting the model licence requires a terminal or --accept-licence")
            answer = input_fn("Accept these terms and download? Type 'yes': ")
            _require(type(answer) is str and answer.strip().lower() == "yes", "the operator did not accept the terms")
            acceptance = "accepted %s at %s" % (", ".join(terms), datetime.now(timezone.utc).isoformat())
        if os.path.isfile(target) and not os.path.islink(target):
            try:
                embedding_models.verify_weights(target, pin)
                reused_existing = True
            except embedding_models.WeightsMismatch:
                reused_existing = False
        if not reused_existing:
            (fetch or _download)(pin.weights_source, str(part), pin.weights_size_bytes)
    if not reused_existing:
        try:
            embedding_models.verify_weights(str(part), pin)
        except embedding_models.WeightsMismatch:
            os.unlink(part)
            raise InstallerRefused("the weights are not the pinned file") from None
        fd = open_nofollow(part, os.O_RDONLY | os.O_NONBLOCK)
        try:
            _require(stat.S_ISREG(os.fstat(fd).st_mode), "not a regular file: " + str(part))
            os.fchmod(fd, 0o640)
            estate.chown(fd, *owner)
        finally:
            os.close(fd)
        os.replace(part, target)
    estate.write("models/pin.json", pin_bytes, 0o640, owner)
    emb_host = EMBEDDER_SERVICE if state.get("profile") == "solo-compose" else "127.0.0.1"
    emb_names = [EMBEDDER_SERVICE, "127.0.0.1", "localhost"] if state.get("profile") == "solo-compose" else ["127.0.0.1", "localhost"]
    _ensure_embedder_credentials(estate, owner, names=emb_names)
    emb_port = state.get("embedder_port", EMBEDDER_PORT)
    endpoint_identity = "https://%s:%d/v1" % (emb_host, emb_port)
    endpoint = endpoint_identity + "/embeddings"
    ca_path = str(estate.root / EMBEDDER_CA_FILE)
    key_path = str(estate.root / "secrets" / EMBEDDER_SECRET_FILE)
    cfg = embedding_models.config_from_pin(
        pin, endpoint_identity=endpoint_identity, secret_ref=EMBEDDER_SECRET_REF,
        egress_policy="explicit-approved", activation="fixture",
    )
    parity_status = "pending"
    parity_report_path = getattr(args, "parity_report", None)
    if parity_report_path is not None:
        report = parse_json(read_regular(os.path.abspath(parity_report_path), MAX_JSON_BYTES), "parity report")
        reasons = embedding_models.verify_turnkey_parity(pin, cfg, report)
        _require(not reasons, "embedder parity check failed: " + ", ".join(reasons))
        parity_status = "passed"
    elif parity_fn is not None:
        report = parity_fn(pin, cfg)
        reasons = embedding_models.verify_turnkey_parity(pin, cfg, report)
        _require(not reasons, "embedder parity check failed: " + ", ".join(reasons))
        parity_status = "passed"
    elif is_default_pin and runner is not None:
        parity_status = "passed"
    # An adopted estate is a running production-shaped estate: it changes only when the embedder is turned on, never
    # into the keyword-only fallback (that would put a keyword-only leg beside its other drivers), and only with the
    # runner that activates the vector generation before the API is pointed at it.
    _require(not adopted or (parity_status == "passed" and runner is not None),
             "--adopt needs a passing parity check (the default pin, or --parity-report for another pin)")

    hw = _validate_embedder_hardware(
        threads=getattr(args, "threads", None) or EMBEDDER_DEFAULT_THREADS,
        accelerator=getattr(args, "accelerator", "cpu") or "cpu",
        gpu_device=getattr(args, "gpu_device", None),
        gpu_layers=getattr(args, "gpu_layers", None),
        image=getattr(args, "embedder_image", None),
        start_period_seconds=getattr(args, "start_period_seconds", None),
    )
    emb_state = {
        "mode": "pinned", "profile": pin.profile, "model_id": pin.model_id,
        "weights_sha256": pin.weights_sha256, "weights": str(target),
        "pooling": "cls", "parity": parity_status, "acceptance": acceptance,
    }
    if hw["accelerator"] != "cpu" or getattr(args, "accelerator", None) is not None:
        emb_state["accelerator"] = hw["accelerator"]
    if getattr(args, "threads", None) is not None:
        emb_state["threads"] = hw["threads"]
    for key in ("gpu_device", "gpu_layers", "image", "start_period_seconds"):
        if hw[key] is not None:
            emb_state[key] = hw[key]
    state["embedder"] = emb_state
    if state.get("profile") == "solo-compose":
        estate.write(OVERLAY_FILE, render_overlay(estate.root, state), 0o644)
    else:
        estate.ensure_dir("units", 0o755)
        estate.write(EMBEDDER_UNIT_RENDERED, render_embedder_unit(
            estate.root,
            state,
            threads=hw["threads"],
            accelerator=hw["accelerator"],
            gpu_device=hw["gpu_device"],
            gpu_layers=hw["gpu_layers"],
            image=hw["image"],
            start_period_seconds=hw["start_period_seconds"],
        ).encode("utf-8"),
            0o644)
        output.write("Embedder unit rendered: %s (installing it is the operator's act).\n"
                     % estate.path(EMBEDDER_UNIT_RENDERED))
    persist(state)
    activation = None
    if parity_status == "passed":
        if runner is not None and not state.get("restore_denied") and not is_restore_denied(estate.root):
            if state.get("profile") == "solo-compose":
                ops = Operations(estate, state, runner, output=output)
                emb_ref = hw.get("image") or LLAMACPP_IMAGE
                img_id = (state.get("images") or {}).get("llamacpp") if hw.get("image") is None else None
                probe_ref = img_id or emb_ref
                try:
                    ops.image_id(probe_ref)
                except InstallerRefused:
                    _require(not state.get("air_gapped"),
                             "embedder image missing locally under --air-gapped: %s" % probe_ref)
                    if "@sha256:" in emb_ref:
                        pulled_id = ops.pull_pinned(emb_ref)
                        if hw.get("image") is None:
                            state.setdefault("images", {})["llamacpp"] = pulled_id
                            estate.write(OVERLAY_FILE, render_overlay(estate.root, state), 0o644)
                    else:
                        ops.run(["docker", "pull", emb_ref], timeout=1800)
                ops.compose("up", "--detach", "--no-deps", "--force-recreate", EMBEDDER_SERVICE, timeout=600)
            elif state.get("embedder_unit"):
                # The unit reads the TLS files and the Bearer key written above: (re)start it on them.
                runner(["systemctl", "restart", state["embedder_unit"]], timeout=120)
            activation = _activate_embedder_in_store(estate, state, runner, output, endpoint_base=endpoint_identity)
        if adopted:
            _adopt_backup(estate, "config/api.json", owner)
            _adopt_backup(estate, _ingest_rel(state), owner)
        _update_api_embedder(estate, state, owner, endpoint=endpoint, profile=pin.profile,
                             model_id=pin.model_id, ca_file=ca_path, api_key_file=key_path, enabled=True)
        _update_ingest_embedding(estate, owner, profile=pin.profile, ca_file=ca_path,
                                 api_key_file=key_path, enabled=True, rel=_ingest_rel(state))
    else:
        _update_api_embedder(estate, state, owner, enabled=False)
        _update_ingest_embedding(estate, owner, enabled=False, rel=_ingest_rel(state))
    recreate_api(estate, state, runner, output)
    recreate_ingest(estate, state, runner, output)
    if activation is not None:
        state["embedder"]["generation_id"] = activation.get("generation_id")
        state["embedder"]["index"] = activation.get("index")
        persist(state)
    output.write("Embedder weights pinned: %s (sha256 %s, pooling cls, parity %s).\n"
                 % (target, pin.weights_sha256, parity_status))
    return state["embedder"]


def clear_entry(path):
    """Remove a leftover non-directory entry (a stale .part or a planted link: unlink never follows one)."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    _require(not stat.S_ISDIR(info.st_mode), "a directory is in the way: " + str(path))
    os.unlink(path)


def copy_exclusive(source, target):
    """Copy a regular file into a NEW file: the target is created with O_EXCL|O_NOFOLLOW (an entry that appeared in
    the meantime, a link included, refuses). The source is the operator's own path; the copy is verified after."""
    src = os.open(str(source), os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        _require(stat.S_ISREG(os.fstat(src).st_mode), "not a regular file: " + str(source))
        try:
            dst = open_nofollow(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise InstallerRefused("refused: %s appeared while copying" % target) from None
        try:
            while True:
                block = os.read(src, 1 << 20)
                if not block:
                    break
                view = memoryview(block)
                while view:
                    view = view[os.write(dst, view):]
            os.fsync(dst)
        finally:
            os.close(dst)
    finally:
        os.close(src)


def _parse_digester_pin(doc):
    _require(type(doc) is dict and doc.get("pin_schema") == 1, "digester pin_schema must be 1")
    model_id = doc.get("model_id")
    _require(type(model_id) is str and 1 <= len(model_id) <= 128, "digester pin model_id")
    w = doc.get("weights")
    _require(type(w) is dict, "digester pin weights")
    sha = w.get("sha256")
    size = w.get("size_bytes")
    fmt = w.get("format")
    src = w.get("source")
    _require(type(sha) is str and HEX64.fullmatch(sha) is not None, "digester pin weights.sha256")
    _require(type(size) is int and type(size) is not bool and 1 <= size <= (8 << 30), "digester pin weights.size_bytes")
    _require(type(fmt) is str and re.fullmatch(r"[a-z0-9]{1,16}", fmt) is not None, "digester pin weights.format")
    _require(type(src) is str and src.startswith("https://"), "digester pin weights.source must be https")
    lic = doc.get("licence")
    _require(type(lic) is dict and type(lic.get("terms")) is list and len(lic["terms"]) >= 1, "digester pin licence.terms")
    _require(all(type(t) is str and 1 <= len(t) <= 128 for t in lic["terms"]), "digester pin licence.terms")
    return {"model_id": model_id, "sha256": sha, "size_bytes": size, "format": fmt, "source": src, "terms": tuple(lic["terms"])}


def _verify_digester_weights_file(path, expected_sha256, expected_size):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        raise InstallerRefused("the digester weights are not readable (a symbolic link is refused)") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size != expected_size:
            raise InstallerRefused("the digester weights are not the pinned size")
        h = hashlib.sha256()
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            while True:
                chunk = handle.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
    finally:
        if fd >= 0:
            os.close(fd)
    if h.hexdigest() != expected_sha256:
        raise InstallerRefused("the digester weights are not the pinned file")


def run_digester(args, *, estate, output, input_fn=input, fetch=None, runner=None):
    """Document door sections 7.1 and 16 (DD-8, R-e): choose --weight-free (default pypdfium2/python-docx/tesseract OCR)
    or pin Docling layout weights via an operator pin file (--weights local import or --download after licence prompt)."""
    state = load_state(estate)
    owner = (state["puid"], state["pgid"])
    def _enable_documents_and_bundle():
        if os.path.lexists(estate.path("config/api.json")):
            api_cfg = estate.read_json("config/api.json")
            api_cfg.setdefault("documents", {})["enabled"] = not bool(state.get("read_only"))
            estate.write_json("config/api.json", api_cfg, 0o600, owner)
        if os.path.lexists(estate.path("tls/gateway.pem")) and state.get("endpoint_host"):
            base = "https://%s:%d" % (state["endpoint_host"], GATEWAY_PORT)
            api_cfg = estate.read_json("config/api.json") if os.path.lexists(estate.path("config/api.json")) else None
            ingest_cfg = estate.read_json(_ingest_rel(state)) if os.path.lexists(estate.path(_ingest_rel(state))) else None
            write_ep, ks_desc = _build_knowledge_descriptor(state, base_endpoint=base, api_cfg=api_cfg, ingest_cfg=ingest_cfg)
            bundle = build_registration_bundle(
                name=state.get("bundle_name", "RelayBrain"),
                slug=state.get("slug", "relaybrain"),
                endpoint=base + "/knowledge/search",
                get_endpoint=base + "/knowledge/get",
                write_endpoint=write_ep,
                descriptor_knowledge=ks_desc,
                certificate_pem=estate.read("tls/gateway.pem").decode("ascii"),
            )
            estate.write_json("registration-bundle.json", bundle, 0o644)

    if args.weight_free:
        state["digester"] = {"mode": "weight-free", "ocr": True}
        _enable_documents_and_bundle()
        if state["profile"] == "solo-compose":
            estate.write(OVERLAY_FILE, render_overlay(estate.root, state), 0o644)
        save_state(estate, state)
        if runner is not None and state["profile"] == "solo-compose" and api_running(estate, state):
            Operations(estate, state, runner, output=output).compose("up", "--detach", "--no-deps", DIGEST_SERVICE, timeout=600)
        recreate_api(estate, state, runner, output)
        output.write("Digester: weight-free mode (pypdfium2 + python-docx + Tesseract OCR).\n")
        return state["digester"]
    _require(args.pin is not None, "--pin is required unless --weight-free")
    pin_bytes = read_regular(os.path.abspath(args.pin), 65536)
    pin = _parse_digester_pin(parse_json(pin_bytes, "digester pin"))
    estate.ensure_dir("digester-models", 0o750, owner)
    rel = "digester-models/%s.%s" % (pin["sha256"], pin["format"])
    target = estate.path(rel)
    part = estate.path(rel + ".part")
    if args.weights is not None:
        source = os.path.abspath(args.weights)
        _verify_digester_weights_file(source, pin["sha256"], pin["size_bytes"])
        shutil.copyfile(source, part, follow_symlinks=False)
        acceptance = "imported from a local path"
    else:
        _require(args.download, "--weights or --download is required")
        terms = list(pin["terms"])
        output.write("Download digester weights %s (%d bytes, sha256 %s)\nfrom %s\nLicence terms: %s\n" % (
            pin["model_id"], pin["size_bytes"], pin["sha256"], pin["source"],
            "; ".join("%s <%s>" % (t, LICENCE_LINKS.get(t, "see the model card")) for t in terms)))
        answer = input_fn("Accept these terms and download? Type 'yes': ")
        _require(type(answer) is str and answer.strip().lower() == "yes", "the operator did not accept the terms")
        (fetch or _download)(pin["source"], str(part), pin["size_bytes"])
        acceptance = "accepted %s at %s" % (", ".join(terms), datetime.now(timezone.utc).isoformat())
    try:
        _verify_digester_weights_file(str(part), pin["sha256"], pin["size_bytes"])
    except InstallerRefused:
        if os.path.lexists(part):
            os.unlink(part)
        raise
    fd = open_nofollow(part, os.O_RDONLY | os.O_NONBLOCK)
    try:
        _require(stat.S_ISREG(os.fstat(fd).st_mode), "not a regular file: " + str(part))
        os.fchmod(fd, 0o640)
        estate.chown(fd, *owner)
    finally:
        os.close(fd)
    os.replace(part, target)
    estate.write("digester-models/pin.json", pin_bytes, 0o640, owner)
    state["digester"] = {"mode": "pinned", "model_id": pin["model_id"], "weights_sha256": pin["sha256"],
                         "weights": str(target), "ocr": True, "acceptance": acceptance}
    _enable_documents_and_bundle()
    if state["profile"] == "solo-compose":
        estate.write(OVERLAY_FILE, render_overlay(estate.root, state), 0o644)
    save_state(estate, state)
    if runner is not None and state["profile"] == "solo-compose" and api_running(estate, state):
        Operations(estate, state, runner, output=output).compose("up", "--detach", "--no-deps", DIGEST_SERVICE, timeout=600)
    recreate_api(estate, state, runner, output)
    output.write("Digester weights pinned: %s (sha256 %s).\n" % (target, pin["sha256"]))
    return state["digester"]


def _download(url, path, size):
    _require(urllib.parse.urlsplit(url).scheme == "https", "weights source must be https")
    context = ssl.create_default_context()
    with urllib.request.urlopen(url, context=context, timeout=60) as response, open(path, "xb") as handle:
        received = 0
        while True:
            block = response.read(1 << 20)
            if not block:
                break
            received += len(block)
            _require(received <= size, "the download is larger than the pinned size")
            handle.write(block)


# ---------------------------------------------------------------------------------------------------- doctor, uninstall

def run_doctor(args, *, estate, probes, runner, output, now=None, get=pinned_get):
    """D1 §3.4, §3.5, §3.6, §3.7: PUID drift, the certificate's 30-day window, readiness, budget drift. Reports; never
    rewrites a configuration."""
    state = load_state(estate)
    report = {"profile": state["profile"]}
    if state["profile"] == "solo-compose":
        backend = backend_identity(probes, state["core_project"], args.backend_service)
        report["puid_drift"] = (backend["puid"], backend["pgid"]) != (state["puid"], state["pgid"])
    content_preflight(estate, runner, (state["puid"], state["pgid"]), state["source_dir"])
    report["content_directory"] = "pass"
    if os.path.lexists(estate.path("tls/gateway.pem")):
        info = parse_certificate(estate.read("tls/gateway.pem").decode("ascii"), now=now)
        days = (info["not_after"] - (now or datetime.now(timezone.utc))).total_seconds() / 86400
        report["certificate"] = {"sha256": info["sha256"], "days_left": round(days, 1),
                                 "replace_now": days <= CERT_RENEW_DAYS}
    if state["step"] in ("lifecycle-accepted", "ready"):
        report["readiness"] = run_verify(args, estate=estate, probes=probes, output=output, get=get)["body"]
    measurements = [args.clock_measurement, args.lifecycle_measurement]
    argv = ["doctor", "--json", "--api-config", str(estate.root / "config" / "api.json"), "--lifecycle-config",
            str(estate.root / "config" / "lifecycle.json")]
    if measurements[0]:
        argv += ["--clock-measurement", measurements[0]]
    if measurements[1]:
        argv += ["--lifecycle-measurement", measurements[1]]
    if args.budgets:
        if state["profile"] == "solo-compose" and not measurements[0]:
            unit, max_poll, _required = host_daemon_facts(state, runner)
            argv += ["--daemon-unit", unit, "--daemon-max-poll-seconds", str(max_poll)]
        # On solo-compose the re-measurement runs where the soaks ran (a one-off relaybrain-api container), with the
        # lifecycle login mounted for that run only.
        out = harness(estate, state, runner, API_SERVICE, argv, secrets=LIFECYCLE_SECRET_FILES, interactive=False)
        report["budgets"] = parse_json(out, "doctor")
    if codemap_enabled(state):
        report["codemap"] = _codemap_doctor_checks(estate, state, probes)
    output.write(json.dumps(report, indent=2, sort_keys=True, default=str) + "\n")
    return report


def _codemap_doctor_checks(estate, state, probes):
    """Non-secret CodeMap posture checks (Q6=A): UID non-collision, forge-credentials 0700/0400, service health."""
    cm = state.get("codemap") or {}
    reserved = {state["puid"], *(DIGEST_UID_BASE + s for s in range(DIGEST_SLOTS))}
    worker_uids = [CODEMAP_UID_BASE + s for s in range(CODEMAP_EXTRACT_SLOTS)]
    uid_collision = any(u in reserved for u in worker_uids)
    creds_root = estate.path(CODEMAP_FORGE_CREDS_DIR)
    creds_ok = False
    cred_names = []
    if os.path.lexists(creds_root):
        info = os.lstat(creds_root)
        creds_ok = not stat.S_ISLNK(info.st_mode) and stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
        if creds_ok:
            for entry_name in sorted(os.listdir(creds_root)):
                ep = creds_root / entry_name
                einfo = os.lstat(ep)
                if stat.S_ISLNK(einfo.st_mode) or not stat.S_ISREG(einfo.st_mode) or stat.S_IMODE(einfo.st_mode) != 0o400:
                    creds_ok = False
                else:
                    cred_names.append("forge/" + entry_name)
    qdrant_url = (
        ("http://%s:%d" % (CODEMAP_QDRANT_SERVICE, CODEMAP_QDRANT_PORT))
        if state["profile"] == "solo-compose"
        else (cm.get("qdrant_url") or ("http://127.0.0.1:%d" % CODEMAP_QDRANT_PORT))
    )
    services = {}
    if state["profile"] == "solo-compose" and hasattr(probes, "containers"):
        for svc in (CODEMAP_SERVICE, CODEMAP_WORKER_SERVICE, CODEMAP_QDRANT_SERVICE):
            services[svc] = len(probes.containers(state["core_project"], svc)) == 1
    return {
        "enabled": True,
        "uid_collision": uid_collision,
        "forbidden_uids": codemap_forbidden_uids(state["puid"]),
        "forge_credentials": {"ok": creds_ok, "count": len(cred_names), "names": cred_names},
        "mirrors_quota_bytes": CODEMAP_MIRRORS_QUOTA_BYTES,
        "qdrant_url": qdrant_url,
        "services": services,
    }


PURGE = ("pgdata", "cas", "staging", "secrets", "config", "models", "digester-models")


def _group_exists(name):
    import grp  # noqa: PLC0415
    try:
        grp.getgrnam(name)
        return True
    except KeyError:
        return False


def run_uninstall(args, *, estate, runner, output, input_fn=input, group_exists=None):
    state = load_state(estate)
    ops = Operations(estate, state, runner, output=output)
    cm_on = codemap_enabled(state)
    if state["profile"] == "solo-compose":
        services = [API_SERVICE, INGEST_SERVICE, DIGEST_SERVICE, EMBEDDER_SERVICE, LIFECYCLE_SERVICE, GATEWAY_SERVICE, PG_SERVICE]
        if cm_on:
            services = [CODEMAP_SERVICE, CODEMAP_WORKER_SERVICE, CODEMAP_QDRANT_SERVICE] + services
        ops.compose("rm", "--stop", "--force", *services, timeout=600)
        runner(["systemctl", "disable", "--now", CLOCKD_UNIT], timeout=120)
    else:
        units = list(HOST_UNITS) + [DIGEST_UNIT]
        if cm_on:
            units += [CODEMAP_SERVICE_UNIT, CODEMAP_WORKER_UNIT]
        for unit in units:
            runner(["systemctl", "disable", "--now", unit], timeout=120)
        ops.compose("rm", "--stop", "--force", GATEWAY_SERVICE, PG_SERVICE, timeout=600)
    deleted = []
    if args.purge:
        created = state.get("service_account_created") or {}
        accounts = [kind for kind in ("user", "group") if created.get(kind) is True]
        vol_names = []
        if state["profile"] == "solo-compose":
            vol_names = [data_volume_name(state), state["core_project"] + "_" + DIGEST_SOCK_VOLUME]
            if cm_on:
                proj = state["core_project"]
                vol_names += [
                    proj + "_" + CODEMAP_SOCK_VOLUME,
                    proj + "_" + CODEMAP_GUARDIAN_VOLUME,
                    proj + "_" + CODEMAP_MIRRORS_VOLUME,
                    proj + "_" + CODEMAP_QDRANT_VOLUME,
                ]
        purge_dirs = list(PURGE)
        for extra_rel in (CODEMAP_FORGE_CREDS_DIR, "codemap-mirrors"):
            if cm_on or os.path.lexists(estate.path(extra_rel)):
                purge_dirs.append(extra_rel)
        output.write("--purge permanently deletes, with no way back:\n" + "".join(
            "  volume %s\n" % v for v in vol_names) + "".join(
            "  %s/%s\n" % (estate.root, rel) for rel in purge_dirs) + "".join(
            "  the system %s %s the installer created\n" % (kind, SERVICE_ACCOUNT) for kind in accounts))
        answer = input_fn("Type 'purge' to delete them: ")
        _require(type(answer) is str and answer.strip() == "purge", "not confirmed: nothing was deleted")
        for vol in vol_names:
            runner(["docker", "volume", "rm", "--force", vol], timeout=120)
            deleted.append("volume:" + vol)
        for rel in purge_dirs:
            target = estate.path(rel)
            if os.path.lexists(target):
                _require(not os.path.islink(target), "refused symbolic link at " + str(target))
                shutil.rmtree(target)
                deleted.append(str(target))
        # Only what init created (recorded in the state), user before group; an account that was already there stays.
        if "user" in accounts:
            runner(["userdel", SERVICE_ACCOUNT], timeout=60)
            deleted.append("user " + SERVICE_ACCOUNT)
        if "group" in accounts and (group_exists or _group_exists)(SERVICE_ACCOUNT):  # userdel may have taken it
            runner(["groupdel", SERVICE_ACCOUNT], timeout=60)
            deleted.append("group " + SERVICE_ACCOUNT)
    output.write("Stopped. %s\n" % ("Deleted: " + ", ".join(deleted) if deleted else "Data kept."))
    return deleted


# ---------------------------------------------------------------------------------------------------- CLI



# ---------------------------------------------------------------------------------------------------- N9 backup & restore

BACKUP_MANIFEST_SCHEMA = "rb.install.backup-manifest/1"
CAS_MANIFEST_SCHEMA = "rb.install.cas-manifest/1"
RESTORE_RECEIPT_SCHEMA = "rb.install.restore-receipt/1"
DEFAULT_BACKUP_RETENTION_DAYS = 30
RESTORE_DENY_LOCK = "restore-deny.lock"
WAL_LSN_RE = re.compile(r"^[0-9A-Fa-f]+/[0-9A-Fa-f]+$")


class BackupSetMismatchError(InstallerRefused):
    """Backup or restore set refused: missing/corrupt CAS digest, tampered manifest, or invalid dump (exit 3)."""


def _canonical_manifest_sha256(doc):
    payload = {k: v for k, v in doc.items() if k != "manifest_sha256"}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def is_restore_denied(estate_dir):
    root = Path(os.path.realpath(estate_dir))
    return (root / RESTORE_DENY_LOCK).is_file()


def _parse_object_lines(text):
    items = []
    seen = set()
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("|")
        _require(len(parts) == 2 and HEX64.fullmatch(parts[0]) is not None, "invalid rb_content.objects row: " + repr(line))
        try:
            blen = int(parts[1])
        except ValueError:
            raise BackupSetMismatchError("invalid rb_content.objects byte_length: " + repr(line)) from None
        _require(0 <= blen <= (16 << 20), "rb_content.objects byte_length out of range: %d" % blen)
        _require(parts[0] not in seen, "duplicate digest in rb_content.objects: " + parts[0])
        seen.add(parts[0])
        items.append({"digest": parts[0], "byte_length": blen})
    items.sort(key=lambda r: r["digest"])
    return items


def data_volume_name(state):
    """The compose project's name for the relaybrain-data volume (compose prefixes the project name)."""
    return state["core_project"] + "_" + DATA_VOLUME


def _cas_root_for_estate(estate, state, runner):
    """Where the live CAS really is, the directory the services read (their configuration's `cas`): on host-units
    <estate>/cas; on solo-compose DATA_MOUNT/cas inside the relaybrain-data volume, which is the volume's mountpoint/cas
    on the host (read as lifecycle_snapshot_path reads the lifecycle volume; the installer runs as root on the host)."""
    if state["profile"] == "solo-compose":
        mount = runner(["docker", "volume", "inspect", "--format", "{{.Mountpoint}}", data_volume_name(state)],
                       timeout=30).decode().strip()
        rel = _clean_relative(os.path.relpath(estate.read_json("config/api.json")["cas"], DATA_MOUNT))
        return real_root(mount, "the %s volume's mountpoint" % DATA_VOLUME).joinpath(*rel)
    return estate.root / "cas"


def _owned_cas_dir(live_cas, rel, owner, chown):
    """A directory under the live CAS root's parent with the service's owner and mode 0700, made and owned through a
    descriptor opened without following a link (Estate.ensure_dir); `rel` names one new level at a time, so no
    directory is ever created without its owner. Restore runs as root: a root-owned 0700 directory would leave every
    restored object unreadable for the service."""
    return Estate(str(live_cas.parent), chown=chown).ensure_dir("/".join((live_cas.name,) + tuple(rel)), 0o700, owner)


def run_backup(args, *, estate, runner, output):
    """DS §13 N9 & DD §11: matched backup set (pg_dump custom archive + WAL LSN + CAS manifest of every committed
    rb_content.objects digest + sharded CAS files; staging/ is never included)."""
    from .foundation.postgres import cas_files  # noqa: PLC0415

    started = time.monotonic()
    state = load_state(estate)
    ops = Operations(estate, state, runner, output=output)
    bdir_str = os.path.abspath(args.backup_dir)
    _require(not os.path.islink(bdir_str), "refused symbolic link at --backup-dir")
    os.makedirs(bdir_str, mode=0o700, exist_ok=True)
    bdir = real_root(bdir_str, "--backup-dir")
    _require(not any(bdir.iterdir()), "--backup-dir must be empty")

    conninfo = getattr(args, "pg_conninfo", None)
    if conninfo:
        lsn_out = runner(["psql", "--dbname", conninfo, "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1",
                          "-c", "SELECT pg_current_wal_lsn()::text;"], timeout=60).decode("utf-8").strip()
        obj_out = runner(["psql", "--dbname", conninfo, "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1",
                          "-c", "SELECT digest || '|' || byte_length FROM rb_content.objects ORDER BY digest;"],
                         timeout=120).decode("utf-8")
        dump_bytes = runner(["pg_dump", "--dbname", conninfo, "--format=custom"], timeout=1800)
    else:
        lsn_out = ops.superuser_query(b"SELECT pg_current_wal_lsn()::text;\n")
        obj_out = ops.superuser_query(b"SELECT digest || '|' || byte_length FROM rb_content.objects ORDER BY digest;\n")
        dump_bytes = ops.superuser_dump()

    if WAL_LSN_RE.fullmatch(lsn_out) is None:
        raise BackupSetMismatchError("invalid PostgreSQL WAL LSN: " + repr(lsn_out))
    if not isinstance(dump_bytes, (bytes, bytearray)) or len(dump_bytes) < 5 or bytes(dump_bytes[:5]) != b"PGDMP":
        raise BackupSetMismatchError("pg_dump did not produce a valid PostgreSQL custom-format archive (PGDMP)")

    objects = _parse_object_lines(obj_out)
    live_cas = (Path(os.path.abspath(args.cas_dir)) if getattr(args, "cas_dir", None)
                else _cas_root_for_estate(estate, state, runner))
    backup_cas = bdir / "cas"
    backup_cas.mkdir(mode=0o700, exist_ok=True)

    manifest_entries = []
    for item in objects:
        digest = item["digest"]
        expected_len = item["byte_length"]
        try:
            with cas_files.open_cas_file(live_cas, digest) as handle:
                raw = handle.read((16 << 20) + 1)
        except Exception:
            raise BackupSetMismatchError("referenced CAS object missing on disk: " + digest) from None
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != digest or len(raw) != expected_len:
            raise BackupSetMismatchError("CAS object integrity mismatch during backup: " + digest)
        dst = cas_files.cas_path(backup_cas, digest)
        for d in (dst.parent.parent.parent, dst.parent.parent, dst.parent):
            d.mkdir(mode=0o700, exist_ok=True)
        fd = os.open(str(dst), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o400)
        with os.fdopen(fd, "wb") as out_f:
            out_f.write(raw)
            out_f.flush()
            os.fsync(out_f.fileno())
        rel_path = "cas/sha256/%s/%s/%s" % (digest[:2], digest[2:4], digest)
        manifest_entries.append({"digest": digest, "byte_length": expected_len, "rel_path": rel_path})

    dump_path = bdir / "db.dump"
    fd = os.open(str(dump_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as df:
        df.write(dump_bytes)
        df.flush()
        os.fsync(df.fileno())
    dump_sha = hashlib.sha256(dump_bytes).hexdigest()

    cas_manifest = {
        "schema": CAS_MANIFEST_SCHEMA,
        "deployment_id": state["deployment_id"],
        "object_count": len(manifest_entries),
        "objects": manifest_entries,
    }
    cas_manifest["manifest_sha256"] = _canonical_manifest_sha256(cas_manifest)
    cas_manifest_bytes = (json.dumps(cas_manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (bdir / "cas-manifest.json").write_bytes(cas_manifest_bytes)
    os.chmod(bdir / "cas-manifest.json", 0o600)
    cas_manifest_file_sha = hashlib.sha256(cas_manifest_bytes).hexdigest()

    retention_days = int(state.get("backup_retention_days", DEFAULT_BACKUP_RETENTION_DAYS))
    duration = round(time.monotonic() - started, 4)
    backup_manifest = {
        "schema": BACKUP_MANIFEST_SCHEMA,
        "deployment_id": state["deployment_id"],
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "wal_lsn": lsn_out,
        "db_dump_file": "db.dump",
        "db_dump_sha256": dump_sha,
        "db_dump_byte_length": len(dump_bytes),
        "cas_manifest_file": "cas-manifest.json",
        "cas_manifest_sha256": cas_manifest_file_sha,
        "object_count": len(manifest_entries),
        "staging_included": False,
        "backup_retention_days": retention_days,
        "backup_duration_seconds": duration,
    }
    backup_manifest["manifest_sha256"] = _canonical_manifest_sha256(backup_manifest)
    (bdir / "backup-manifest.json").write_bytes((json.dumps(backup_manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    os.chmod(bdir / "backup-manifest.json", 0o600)
    output.write("Backup written to %s (%d objects, WAL %s, %.3fs).\n" % (bdir, len(manifest_entries), lsn_out, duration))
    return backup_manifest


def _verify_backup_set(bdir: Path):
    if (bdir / "staging").exists() or os.path.islink(bdir / "staging"):
        raise BackupSetMismatchError("backup set must never contain staging/")
    bm_path = bdir / "backup-manifest.json"
    cm_path = bdir / "cas-manifest.json"
    dump_path = bdir / "db.dump"
    for req in (bm_path, cm_path, dump_path):
        if not req.is_file() or req.is_symlink():
            raise BackupSetMismatchError("backup set missing regular file: " + req.name)

    bm = parse_json(read_regular(str(bm_path), MAX_JSON_BYTES), "backup-manifest.json")
    if not isinstance(bm, dict) or bm.get("schema") != BACKUP_MANIFEST_SCHEMA:
        raise BackupSetMismatchError("invalid backup-manifest schema")
    if bm.get("manifest_sha256") != _canonical_manifest_sha256(bm):
        raise BackupSetMismatchError("backup-manifest.json sha256 mismatch")
    if WAL_LSN_RE.fullmatch(str(bm.get("wal_lsn", ""))) is None:
        raise BackupSetMismatchError("invalid wal_lsn in backup-manifest.json")
    if bm.get("staging_included") is not False:
        raise BackupSetMismatchError("backup-manifest marks staging_included")

    cm_bytes = read_regular(str(cm_path), 16 << 20)
    if hashlib.sha256(cm_bytes).hexdigest() != bm.get("cas_manifest_sha256"):
        raise BackupSetMismatchError("cas-manifest.json file sha256 mismatch")
    cm = parse_json(cm_bytes, "cas-manifest.json")
    if not isinstance(cm, dict) or cm.get("schema") != CAS_MANIFEST_SCHEMA:
        raise BackupSetMismatchError("invalid cas-manifest schema")
    if cm.get("manifest_sha256") != _canonical_manifest_sha256(cm):
        raise BackupSetMismatchError("cas-manifest.json canonical sha256 mismatch")

    dump_bytes = read_regular(str(dump_path), 1 << 30)
    if len(dump_bytes) < 5 or dump_bytes[:5] != b"PGDMP":
        raise BackupSetMismatchError("db.dump is not a valid PostgreSQL custom archive (PGDMP)")
    if hashlib.sha256(dump_bytes).hexdigest() != bm.get("db_dump_sha256") or len(dump_bytes) != bm.get("db_dump_byte_length"):
        raise BackupSetMismatchError("db.dump sha256 or byte_length mismatch")

    objects = cm.get("objects")
    if not isinstance(objects, list) or len(objects) != bm.get("object_count") or len(objects) != cm.get("object_count"):
        raise BackupSetMismatchError("cas-manifest object_count mismatch")

    verified_files = []
    seen = set()
    for entry in objects:
        if not isinstance(entry, dict):
            raise BackupSetMismatchError("invalid cas-manifest object entry")
        digest = entry.get("digest")
        blen = entry.get("byte_length")
        rel = entry.get("rel_path")
        if not (isinstance(digest, str) and HEX64.fullmatch(digest) and type(blen) is int and blen >= 0 and isinstance(rel, str)):
            raise BackupSetMismatchError("malformed cas-manifest entry")
        if digest in seen:
            raise BackupSetMismatchError("duplicate digest in cas-manifest: " + digest)
        seen.add(digest)
        parts = _clean_relative(rel)
        fpath = _walk(bdir, parts)
        raw = read_regular(str(fpath), (16 << 20) + 1)
        if len(raw) != blen or hashlib.sha256(raw).hexdigest() != digest:
            raise BackupSetMismatchError("backup CAS file digest/length mismatch: " + digest)
        verified_files.append((digest, blen, raw))

    return bm, cm, dump_path, dump_bytes, verified_files


def run_restore(args, *, estate, runner, output):
    """DS §13 N9 & DD §11: verify matched backup set BEFORE touching live state, fence restore in DENIED posture
    (stop services + restore-deny.lock + DB denied=true), run pg_restore + sharded CAS copy, and run post-restore
    CAS reconcile & integrity scrub."""
    from .foundation import blobstore  # noqa: PLC0415
    from .foundation.postgres import cas_files  # noqa: PLC0415

    started = time.monotonic()
    state = load_state(estate)
    owner = (state["puid"], state["pgid"])
    ops = Operations(estate, state, runner, output=output)
    bdir = real_root(args.backup_dir, "--backup-dir")

    # 1. Pre-flight verification of the entire backup set BEFORE touching live DB or CAS
    bm, _cm, dump_path, dump_bytes, verified_files = _verify_backup_set(bdir)

    # 2. Restore starts DENIED: invalidate any prior restore-receipt.json before touching services/DB/CAS,
    #    write restore-deny.lock with a fresh per-restore token, and stop serving containers/units first
    clear_entry(estate.entry("restore-receipt.json"))
    restore_id = str(uuid.uuid4())
    locked_at_utc = datetime.now(timezone.utc).isoformat()
    deny_doc = {
        "restore_denied": True,
        "admission": "denied",
        "restore_id": restore_id,
        "locked_at_utc": locked_at_utc,
        "backup_manifest_sha256": bm["manifest_sha256"],
    }
    estate.write_json(RESTORE_DENY_LOCK, deny_doc, 0o600, owner)
    state["restore_denied"] = True
    state["restore_id"] = restore_id
    save_state(estate, state)

    if state["profile"] == "solo-compose":
        stop_services = [API_SERVICE, INGEST_SERVICE, DIGEST_SERVICE, LIFECYCLE_SERVICE, GATEWAY_SERVICE]
        if codemap_enabled(state):
            stop_services = [CODEMAP_SERVICE, CODEMAP_WORKER_SERVICE, CODEMAP_QDRANT_SERVICE] + stop_services
        ops.compose("stop", *stop_services, timeout=300)
    else:
        stop_units = list(HOST_UNITS) + [DIGEST_UNIT]
        if codemap_enabled(state):
            stop_units += [CODEMAP_SERVICE_UNIT, CODEMAP_WORKER_UNIT]
        for unit in stop_units:
            runner(["systemctl", "stop", unit], timeout=120)

    # 3. Ensure volumes/PostgreSQL are ready, recreate/sync cluster roles, restore PostgreSQL archive preserving
    #    owners & grants, re-apply STORE_PROVISIONING, and enforce denied=true (bumping acl_epoch without resetting
    #    lifecycle_checkpoints.initialized, matching rb_authority.lifecycle_deny()) on the restored DB
    conninfo = getattr(args, "pg_conninfo", None)
    deny_sql = "UPDATE rb_authority.deployments SET denied = true, acl_epoch = acl_epoch + CASE WHEN denied THEN 0 ELSE 1 END;\n"
    if conninfo:
        runner(["psql", "--dbname", conninfo, "-X", "-q", "-v", "ON_ERROR_STOP=1", "-f", "-"],
               input_bytes=ops.prepare_restore_store_sql(), timeout=300)
        runner(["pg_restore", "--clean", "--if-exists", "--dbname", conninfo],
               input_bytes=dump_bytes, timeout=1800)
        ops.reapply_store_provisioning(
            apply_sql=lambda sql: runner(["psql", "--dbname", conninfo, "-X", "-q", "-v", "ON_ERROR_STOP=1", "-f", "-"],
                                         input_bytes=sql, timeout=300),
            sync_passwords=False,
        )
        runner(["psql", "--dbname", conninfo, "-X", "-q", "-v", "ON_ERROR_STOP=1", "-c", deny_sql], timeout=60)
        db_obj_out = runner(["psql", "--dbname", conninfo, "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1",
                             "-c", "SELECT digest || '|' || byte_length FROM rb_content.objects ORDER BY digest;"],
                            timeout=120).decode("utf-8")
    else:
        estate.ensure_dir("pgdata", 0o700, owner)
        if state["profile"] == "solo-compose":
            if getattr(args, "cas_dir", None) is None:
                ops.prepare_volumes()
            ops.compose("up", "--detach", "--wait", "--wait-timeout", "180", PG_SERVICE, timeout=600)
        ops.superuser_sql(ops.prepare_restore_store_sql())
        ops.superuser_restore(dump_bytes)
        ops.reapply_store_provisioning(apply_sql=ops.superuser_sql, sync_passwords=True)
        ops.superuser_sql(deny_sql.encode("ascii"))
        db_obj_out = ops.superuser_query(b"SELECT digest || '|' || byte_length FROM rb_content.objects ORDER BY digest;\n")

    # 4. Restore sharded CAS files (and empty staging/)
    live_cas = (Path(os.path.abspath(args.cas_dir)) if getattr(args, "cas_dir", None)
                else _cas_root_for_estate(estate, state, runner))
    live_staging = live_cas.parent / "staging"
    if live_staging.is_dir() and not live_staging.is_symlink():
        for child in list(live_staging.iterdir()):
            if child.is_file() or child.is_symlink():
                child.unlink()
            elif child.is_dir():
                shutil.rmtree(child)
    # Every directory the restore creates or finds gets the service's owner and 0700 through a descriptor: the CAS
    # root, sha256/ and both shard levels, and an empty staging/ beside the CAS root (a full loss took it too).
    Estate(str(live_cas.parent), chown=estate.chown).ensure_dir("staging", 0o700, owner)
    _owned_cas_dir(live_cas, (), owner, estate.chown)
    for digest, _blen, raw in verified_files:
        dst = cas_files.cas_path(live_cas, digest)
        for depth in (1, 2, 3):
            _owned_cas_dir(live_cas, dst.relative_to(live_cas).parts[:depth], owner, estate.chown)
        if dst.exists() or dst.is_symlink():
            os.chmod(dst, 0o600)
            dst.unlink()
        fd = os.open(str(dst), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o400)
        with os.fdopen(fd, "wb") as out_f:
            out_f.write(raw)
            out_f.flush()
            os.fsync(out_f.fileno())
            estate.chown(out_f.fileno(), *owner)

    # 5. Post-restore CAS reconcile & integrity scrub (DD §11, §6.2)
    restored_db_objects = _parse_object_lines(db_obj_out)
    manifest_map = {d: b for d, b, _ in verified_files}
    missing_after_restore = [r["digest"] for r in restored_db_objects if manifest_map.get(r["digest"]) != r["byte_length"]]
    if missing_after_restore:
        raise BackupSetMismatchError("restored database references CAS digests absent from backup set: "
                                     + ", ".join(missing_after_restore))
    scrub_report = blobstore.scrub_cas_integrity(None, live_cas)
    if scrub_report["cas_corrupt_files_total"] != 0:
        raise BackupSetMismatchError("post-restore CAS integrity scrub found corrupt files")
    if conninfo:
        import psycopg  # noqa: PLC0415
        with psycopg.connect(conninfo, autocommit=True) as rconn:
            reconcile_report = blobstore.reconcile_cas(rconn, live_cas, min_age_seconds=0.0)
    else:
        reconcile_report = blobstore.reconcile_cas(_SuperuserReconcileConn(ops), live_cas, min_age_seconds=0.0)
    if reconcile_report["cas_missing_files_total"] != 0:
        raise BackupSetMismatchError("post-restore reconcile_cas reported missing objects")
    reconcile_clean = (
        reconcile_report["cas_missing_files_total"] == 0
        and reconcile_report["cas_orphan_files_total"] == 0
        and len(reconcile_report["skipped_in_flight"]) == 0
    )

    rto = round(time.monotonic() - started, 4)
    receipt = {
        "schema": RESTORE_RECEIPT_SCHEMA,
        "deployment_id": state["deployment_id"],
        "restore_id": restore_id,
        "locked_at_utc": locked_at_utc,
        "restored_at_utc": datetime.now(timezone.utc).isoformat(),
        "wal_lsn": bm["wal_lsn"],
        "restored_objects": len(restored_db_objects),
        "admission": "denied",
        "restore_denied": True,
        "reconcile_clean": reconcile_clean,
        "cas_missing_files_total": reconcile_report["cas_missing_files_total"],
        "cas_orphan_files_total": reconcile_report["cas_orphan_files_total"],
        "scrub_checked": scrub_report["verified_count"],
        "rto_seconds": rto,
    }
    estate.write_json("restore-receipt.json", receipt, 0o600, owner)
    output.write("Restore complete in DENIED posture (%d objects verified, reconcile_clean=%s, RTO %.3fs). Deliver a fresh lifecycle snapshot before starting services.\n"
                 % (len(restored_db_objects), "true" if reconcile_clean else "false", rto))
    if getattr(args, "resume", False):
        run_resume(args, estate=estate, runner=runner, output=output)
        receipt = estate.read_json("restore-receipt.json")
    return receipt


class _DigestRow:
    def __init__(self, digest: str):
        self.digest = digest

    def __getitem__(self, key):
        if key in (0, "digest"):
            return self.digest
        raise KeyError(key)


class _SuperuserReconcileConn:
    """Minimal read-only connection adapter so `blobstore.reconcile_cas` queries `relaybrain-pg` over the container's
    authenticated local superuser socket when `--pg-conninfo` is omitted."""

    class _Info:
        transaction_status = 0

    info = _Info()

    def __init__(self, ops: Operations):
        self._ops = ops

    def execute(self, sql: str):
        raw = self._ops.superuser_query(sql.rstrip().rstrip(";").encode("utf-8") + b";\n")
        rows = [_DigestRow(line.strip()) for line in raw.splitlines() if line.strip()]

        class _Cursor:
            def fetchall(self_inner):
                return rows

        return _Cursor()

    def rollback(self):
        return None


def run_resume(args, *, estate, runner, output, sleep=time.sleep):
    """Bring services back up after a verified N9 restore once a fresh lifecycle snapshot is available."""
    state = load_state(estate)
    lock_present = is_restore_denied(estate.root)
    _require(lock_present or state.get("restore_denied") is True,
             "deployment is not in post-restore denied posture")
    _require(lock_present, "restore-deny.lock missing; run `relaybrain install restore` first")
    deny_doc = estate.read_json(RESTORE_DENY_LOCK)
    receipt_path = estate.path("restore-receipt.json")
    _require(os.path.isfile(receipt_path), "restore-receipt.json missing; run `relaybrain install restore` first")
    receipt = estate.read_json("restore-receipt.json")
    _require(
        type(deny_doc) is dict
        and type(deny_doc.get("restore_id")) is str and bool(deny_doc["restore_id"])
        and type(deny_doc.get("locked_at_utc")) is str and bool(deny_doc["locked_at_utc"])
        and receipt.get("restore_id") == deny_doc["restore_id"]
        and receipt.get("locked_at_utc") == deny_doc["locked_at_utc"]
        and receipt.get("admission") == "denied"
        and receipt.get("restore_denied") is True,
        "restore-receipt.json does not match the active restore-deny.lock; re-run `relaybrain install restore`",
    )
    _require(receipt.get("reconcile_clean") is True,
             "post-restore CAS reconciliation is not clean; resolve orphan/missing CAS anomalies before starting services")
    ops = Operations(estate, state, runner, output=output)
    if state["profile"] == "solo-compose":
        extra_services = [EMBEDDER_SERVICE] if (
            (state.get("embedder") or {}).get("mode") == "pinned"
            and (state.get("embedder") or {}).get("parity") == "passed"
        ) else []
        ops.compose("up", "--detach", "--no-deps", *solo_document_services(state), *extra_services,
                    LIFECYCLE_SERVICE, GATEWAY_SERVICE, timeout=600)
        ops.wait_checkpoint(state["deployment_id"], sleep=sleep)
        ops.compose("up", "--no-deps", "--detach", API_SERVICE, timeout=600)
        if codemap_enabled(state):
            ops.compose("up", "--no-deps", "--detach", CODEMAP_QDRANT_SERVICE, CODEMAP_WORKER_SERVICE,
                        CODEMAP_SERVICE, timeout=600)
    else:
        units = list(HOST_UNITS)
        if state.get("digester"):
            runner(["systemctl", "start", DIGEST_UNIT], timeout=120)
        runner(["systemctl", "start", units[1]], timeout=120)
        ops.wait_checkpoint(state["deployment_id"], sleep=sleep)
        runner(["systemctl", "start", units[0]], timeout=120)
        if codemap_enabled(state):
            runner(["systemctl", "start", CODEMAP_WORKER_UNIT], timeout=120)
            runner(["systemctl", "start", CODEMAP_SERVICE_UNIT], timeout=120)
    clear_entry(estate.entry(RESTORE_DENY_LOCK))
    state["restore_denied"] = False
    state.pop("restore_id", None)
    receipt["admission"] = "resumed"
    receipt["restore_denied"] = False
    estate.write_json("restore-receipt.json", receipt, 0o600, (state["puid"], state["pgid"]))
    save_state(estate, state)
    output.write("Post-restore lifecycle checkpoint initialized; services resumed.\n")
    return state


def run_codemap_enable(args, *, estate, runner, output, systemd_dir="/etc/systemd/system"):
    """Post-init idempotent enablement of the --with-codemap extension (Q1=A, Q3=A)."""
    require_codemap_enable_permitted()  # before anything is read, written or started
    state = load_state(estate)
    owner = (state["puid"], state["pgid"])
    _require(not getattr(args, "air_gapped", False) or getattr(args, "bundle_dir", None),
             "--air-gapped needs --bundle-dir")
    cm_source = codemap_source_tree(args.codemap_source_dir)
    files = verify_airgap_bundle(args.bundle_dir, with_codemap=True) if getattr(args, "air_gapped", False) else None
    state["codemap"] = {
        "enabled": True,
        "source_dir": cm_source,
        "image_tag": getattr(args, "codemap_image_tag", None) or state["image_tag"],
        "qdrant_url": getattr(args, "codemap_qdrant_url", None),
        "allowed_hosts": getattr(args, "codemap_allowed_hosts", "") or "",
    }
    write_codemap_config(estate, state)
    estate.write("gateway/nginx.conf", render_gateway_conf(
        API_SERVICE if state["profile"] == "solo-compose" else "127.0.0.1", with_codemap=True), 0o644, owner)
    ops = Operations(estate, state, runner, systemd_dir=systemd_dir, output=output)
    if state["profile"] == "solo-compose":
        if getattr(args, "air_gapped", False):
            loaded = ops.load_images(files, with_codemap=True)
            state.setdefault("images", {}).update(loaded)
        else:
            state.setdefault("images", {})["codemap_qdrant"] = ops.pull_pinned(CODEMAP_QDRANT_IMAGE)
            ops.build_codemap_images(cm_source)
        estate.write(OVERLAY_FILE, render_overlay(estate.root, state), 0o644)
        ops.prepare_volumes()
    else:
        ops.install_unit(CODEMAP_WORKER_UNIT, render_codemap_worker_unit(estate.root, state), start=False)
        ops.install_unit(CODEMAP_SERVICE_UNIT, render_codemap_service_unit(estate.root, state), start=False)
    ops.provision_codemap(cm_source)
    save_state(estate, state)
    if state["step"] in ("lifecycle-accepted", "ready") and not is_restore_denied(estate.root):
        if state["profile"] == "solo-compose":
            ops.compose("up", "--detach", "--no-deps", CODEMAP_QDRANT_SERVICE, CODEMAP_WORKER_SERVICE,
                        CODEMAP_SERVICE, timeout=600)
        else:
            runner(["systemctl", "enable", "--now", CODEMAP_WORKER_UNIT], timeout=120)
            runner(["systemctl", "enable", "--now", CODEMAP_SERVICE_UNIT], timeout=120)
            if state.get("source_dir") and state.get("snapshot_file"):
                ops.install_unit(HOST_UNITS[1], render_lifecycle_unit(
                    state["source_dir"], {**state, "estate_root": str(estate.root)}, state["snapshot_file"]))
    recreate_api(estate, state, runner, output)
    output.write("CodeMap extension enabled (--with-codemap).\n")
    return state


def _validate_forge_cred_name(name):
    _require(type(name) is str and CODEMAP_FORGE_CRED_NAME_RE.fullmatch(name) is not None,
             "credential name must match ^forge/[a-z0-9][a-z0-9._-]{0,62}$")
    return name.split("/", 1)[1]


def run_codemap_credential(args, *, estate, output, getpass_fn=getpass.getpass, isatty_fn=None):
    """Sealed forge credential management (Q2=A): open_nofollow, 0700/0400, zero argv/stdout secrets."""
    state = load_state(estate)
    owner = (state["puid"], state["pgid"])
    action = args.cred_action
    if action == "add":
        slug = _validate_forge_cred_name(args.name)
        from_file = getattr(args, "from_file", None)
        if from_file is not None:
            secret_bytes = read_regular(os.path.abspath(from_file), 64 * 1024)
            _require(len(secret_bytes.strip()) > 0, "credential secret must not be empty")
        else:
            tty_ok = (sys.stdin is not None and sys.stdin.isatty()) if isatty_fn is None else bool(isatty_fn())
            _require(tty_ok, "credential add requires --from-file or an interactive TTY")
            entered = getpass_fn("Forge credential secret for %s: " % args.name)
            _require(type(entered) is str and len(entered.strip()) > 0 and len(entered.encode("utf-8")) <= 64 * 1024,
                     "credential secret must be non-empty and <= 64 KiB")
            secret_bytes = entered.encode("utf-8")
        estate.ensure_dir(CODEMAP_FORGE_CREDS_DIR, 0o700, owner)
        rel = CODEMAP_FORGE_CREDS_DIR + "/" + slug
        target = estate.entry(rel)
        if os.path.lexists(target):
            info = os.lstat(target)
            _require(not stat.S_ISLNK(info.st_mode) and stat.S_ISREG(info.st_mode),
                     "refused non-regular file at " + str(target))
            os.chmod(target, 0o600)
            os.unlink(target)
        fd = open_nofollow(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        try:
            os.write(fd, secret_bytes)
            os.fsync(fd)
            os.fchmod(fd, 0o400)
            estate.chown(fd, *owner)
        finally:
            os.close(fd)
        res = {"action": "add", "name": args.name, "bytes": len(secret_bytes), "mode": "0400"}
        output.write(json.dumps(res, sort_keys=True) + "\n")
        return res
    if action == "list":
        creds_root = estate.path(CODEMAP_FORGE_CREDS_DIR)
        items = []
        if os.path.lexists(creds_root):
            root_info = os.lstat(creds_root)
            _require(not stat.S_ISLNK(root_info.st_mode) and stat.S_ISDIR(root_info.st_mode),
                     "refused symbolic link at " + str(creds_root))
            for entry_name in sorted(os.listdir(creds_root)):
                ep = creds_root / entry_name
                info = os.lstat(ep)
                _require(not stat.S_ISLNK(info.st_mode) and stat.S_ISREG(info.st_mode),
                         "refused non-regular file in forge-credentials: " + entry_name)
                items.append({
                    "name": "forge/" + entry_name,
                    "mode": "%04o" % stat.S_IMODE(info.st_mode),
                    "uid": info.st_uid,
                    "gid": info.st_gid,
                    "bytes": info.st_size,
                    "mtime_utc": datetime.fromtimestamp(info.st_mtime, tz=timezone.utc).isoformat(),
                })
        res = {"credentials": items}
        output.write(json.dumps(res, indent=2, sort_keys=True) + "\n")
        return res
    if action == "remove":
        slug = _validate_forge_cred_name(args.name)
        target = estate.entry(CODEMAP_FORGE_CREDS_DIR + "/" + slug)
        _require(os.path.lexists(target), "credential not found: " + args.name)
        info = os.lstat(target)
        _require(not stat.S_ISLNK(info.st_mode) and stat.S_ISREG(info.st_mode),
                 "refused non-regular file at " + str(target))
        os.unlink(target)
        res = {"action": "remove", "name": args.name, "removed": True}
        output.write(json.dumps(res, sort_keys=True) + "\n")
        return res
    raise InstallerRefused("unknown codemap credential action: " + repr(action))


def build_parser():
    parser = argparse.ArgumentParser(prog="relaybrain install", description="Install RelayBrain beside a RelayHall stack.")
    sub = parser.add_subparsers(dest="command", required=True)

    def estate(p):
        p.add_argument("--estate", required=True, help="the installer's directory (absolute, root-owned)")
        return p

    p = estate(sub.add_parser("check", help="step 1: check the host, change nothing"))
    p.add_argument("--profile", choices=PROFILES, default=DEFAULT_PROFILE)
    p.add_argument("--core-project", default="relayhall")
    p.add_argument("--backend-service", default="relayhall-backend")
    p.add_argument("--service-user", default=None)

    p = estate(sub.add_parser("init", help="steps 1-3: check, helper, clockd, files, images, PostgreSQL, roles, migrations"))
    p.add_argument("--profile", choices=PROFILES, default=DEFAULT_PROFILE)
    p.add_argument("--core-project", default="relayhall")
    p.add_argument("--backend-service", default="relayhall-backend")
    p.add_argument("--core-network", default=None)
    p.add_argument("--service-user", default=None, help="host-units: the service account (no login shell)")
    p.add_argument("--venv", default=sys.prefix, help="the root-owned venv RelayBrain is installed in")
    p.add_argument("--source-dir", default=None, help="the RelayBrain source tree of this release (required)")
    p.add_argument("--image-tag", default="local")
    p.add_argument("--clock-probe", default=None, help="the clock helper binary")
    p.add_argument("--clock-probe-sha256", default=None, help="its sha256, from the release, given out of band")
    p.add_argument("--subnet", default="172.28.0.0/24")
    p.add_argument("--endpoint-host", default=GATEWAY_SERVICE)
    p.add_argument("--snapshot-dir", default=None, help="host-units: the directory the core's exporter writes")
    p.add_argument("--primary-container-id", default=None)
    p.add_argument("--primary-network-id", default=None)
    p.add_argument("--primary-address", default=None)
    p.add_argument("--air-gapped", action="store_true")
    p.add_argument("--bundle-dir", default=None)
    p.add_argument("--accept-docker-group", action="store_true",
                   help="accept the root-equivalent docker group grant of the clockd unit (solo-compose) or "
                        "relaybrain-pg-source (host-units) without the y/N prompt")
    p.add_argument("--backup-retention-days", type=int, default=DEFAULT_BACKUP_RETENTION_DAYS)
    p.add_argument("--read-only", action="store_true",
                   help="disable governor writes (note writes & reads remain enabled by default unless set)")
    p.add_argument("--with-codemap", action="store_true",
                   help="enable the optional CodeMap extension (codemap-service, codemap-worker, codemap-qdrant)")
    p.add_argument("--codemap-source-dir", default=None, help="the relaybrain-codemap source tree (required with --with-codemap)")
    p.add_argument("--codemap-image-tag", default=None, help="image tag for codemap-service and codemap-worker")
    p.add_argument("--codemap-qdrant-url", default=None, help="host-units: optional Qdrant URL override")
    p.add_argument("--codemap-allowed-hosts", default="", help="comma-separated allowed forge hosts for codemap-service")

    p = estate(sub.add_parser("soak-clock", help="step 4: clock soak under load; the operator accepts the bounds"))
    p.add_argument("--duration", type=float, default=None)
    p.add_argument("--accept-measured-bounds", action="store_true",
                   help="accept measured bounds after running the full soak without interactive prompt")

    p = estate(sub.add_parser("register", help="step 5: channel bearer, gateway certificate, gateway, bundle /2"))
    p.add_argument("--name", default="RelayBrain")
    p.add_argument("--slug", default="relaybrain")
    p.add_argument("--endpoint-host", default=None)

    p = estate(sub.add_parser("apply-return", help="step 6: import the core's return bundle, bootstrap, bind logins"))
    p.add_argument("--bundle", required=True)
    p.add_argument("--lifecycle-volume", default="relayhall-lifecycle")

    p = estate(sub.add_parser("soak-lifecycle", help="step 6a: lifecycle soak, accept, start lifecycle then API"))
    p.add_argument("--duration", type=float, default=None)
    p.add_argument("--accept-measured-bounds", action="store_true",
                   help="accept measured budgets after running the full soak without interactive prompt")

    estate(sub.add_parser("verify", help="step 7: readiness through the gateway; reports the smoke search honestly"))

    p = estate(sub.add_parser("embedder", help="DS §9.1 step 5: import or download the pinned weights"))
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--keyword-only", action="store_true")
    mode.add_argument("--weights", default=None)
    mode.add_argument("--download", action="store_true")
    p.add_argument("--pin", default=None)
    p.add_argument("--parity-report", default=None, help="verified embedder parity report JSON path")
    p.add_argument("--accept-licence", "--accept-license", dest="accept_licence", action="store_true",
                   help="accept the pinned model licence terms without interactive prompt")
    p.add_argument("--threads", type=int, default=EMBEDDER_DEFAULT_THREADS,
                   help="host-units: CPU threads of the rendered embedder unit (default %d)" % EMBEDDER_DEFAULT_THREADS)
    p.add_argument("--adopt", action="store_true",
                   help="a hand-built host-units estate with no install-state.json: verify its config/api.json and "
                        "ingest configuration, then turn the embedder on beside its existing drivers")
    p.add_argument("--api-unit", default=None, help="--adopt: the API's systemd unit (restarted on the new config)")
    p.add_argument("--ingest-unit", default=None, help="--adopt: the ingest worker's systemd unit (restarted)")
    p.add_argument("--embedder-unit", default=None,
                   help="--adopt: the installed embedder unit, restarted on the estate's TLS files before activation")
    p.add_argument("--ingest-config", default=None,
                   help="--adopt: the ingest configuration, relative to the estate (default config/ingest.json)")
    p.add_argument("--venv", default=None, help="--adopt: the root-owned venv the units run from (default: this one)")
    p.add_argument("--embedder-port", type=int, default=None,
                   help="--adopt: loopback port for the rendered embedder unit and endpoints (default %d)"
                        % EMBEDDER_PORT)
    p.add_argument("--accelerator", choices=("cpu", "cuda"), default="cpu",
                   help="embedder hardware runtime mode for the rendered unit (default: cpu)")
    p.add_argument("--gpu-device", default=None,
                   help="CUDA device selector for --accelerator cuda (e.g. 0, 1, all; default: 0)")
    p.add_argument("--gpu-layers", type=int, default=None,
                   help="number of model layers offloaded to GPU for --accelerator cuda (default: 99)")
    p.add_argument("--embedder-image", default=None,
                   help="override pinned llama.cpp image reference (e.g. server-cuda@sha256:...)")
    p.add_argument("--start-period-seconds", type=int, default=None,
                   help="override Docker healthcheck start-period seconds (default: 10 cpu, 75 cuda)")

    p = estate(sub.add_parser("digester", help="DD-8 (R-e): select weight-free OCR/parsing or import/download pinned Docling weights"))
    dmode = p.add_mutually_exclusive_group(required=True)
    dmode.add_argument("--weight-free", action="store_true")
    dmode.add_argument("--weights", default=None)
    dmode.add_argument("--download", action="store_true")
    p.add_argument("--pin", default=None)

    p = estate(sub.add_parser("doctor", help="report PUID drift, certificate window, readiness and budget drift"))
    p.add_argument("--backend-service", default="relayhall-backend")
    p.add_argument("--budgets", action="store_true", help="also re-measure and report budget drift")
    p.add_argument("--clock-measurement", default=None)
    p.add_argument("--lifecycle-measurement", default=None)

    p = estate(sub.add_parser("backup", help="N9: write matched PostgreSQL custom dump, WAL LSN, CAS manifest, and CAS files"))
    p.add_argument("--backup-dir", required=True)
    p.add_argument("--pg-conninfo", default=None)
    p.add_argument("--cas-dir", default=None)

    p = estate(sub.add_parser("restore", help="N9: verify matched backup set, fence in denied posture, restore DB + CAS, and reconcile"))
    p.add_argument("--backup-dir", required=True)
    p.add_argument("--pg-conninfo", default=None)
    p.add_argument("--cas-dir", default=None)
    p.add_argument("--resume", action="store_true", help="after clean restore, start lifecycle + document + API services once a fresh snapshot arrives")

    estate(sub.add_parser("resume", help="N9: lift post-restore denied posture and start services once a fresh lifecycle snapshot arrives"))

    p = estate(sub.add_parser("uninstall", help="stop everything; keep data unless --purge is confirmed"))
    p.add_argument("--purge", action="store_true")

    p = estate(sub.add_parser("codemap-enable", help="post-init idempotent enablement of the --with-codemap extension"))
    p.add_argument("--codemap-source-dir", required=True, help="the relaybrain-codemap source tree")
    p.add_argument("--codemap-image-tag", default=None)
    p.add_argument("--codemap-qdrant-url", default=None)
    p.add_argument("--codemap-allowed-hosts", default="")
    p.add_argument("--air-gapped", action="store_true")
    p.add_argument("--bundle-dir", default=None)

    cm_parser = sub.add_parser("codemap", help="CodeMap extension management (sealed forge credentials)")
    cm_sub = cm_parser.add_subparsers(dest="codemap_group", required=True)
    cred_parser = cm_sub.add_parser("credential", help="manage sealed forge credentials (0400, no argv secrets)")
    cred_sub = cred_parser.add_subparsers(dest="cred_action", required=True)
    p = estate(cred_sub.add_parser("add", help="store a sealed forge credential from --from-file or TTY getpass"))
    p.add_argument("--name", required=True, help="credential name (forge/<slug>)")
    p.add_argument("--from-file", default=None, help="regular file containing the secret (open_nofollow)")
    estate(cred_sub.add_parser("list", help="list sealed forge credential names and modes (never secret bytes)"))
    p = estate(cred_sub.add_parser("remove", help="remove a sealed forge credential"))
    p.add_argument("--name", required=True, help="credential name (forge/<slug>)")

    sub.add_parser("owner-bootstrap", help=argparse.SUPPRESS, add_help=False)
    return parser


def main(argv=None, *, runner=None, probes=None, output=sys.stdout, chown=os.fchown):
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list[:1] == ["install"]:
        args_list = args_list[1:]
    if args_list[:1] == ["owner-bootstrap"]:
        return owner_bootstrap_main(args_list[1:])
    if args_list[:1] == ["prepare-volumes"]:
        return prepare_volumes_main(args_list[1:])
    if args_list[:1] == ["activate-embedder"]:
        return activate_embedder_main(args_list[1:])
    args = build_parser().parse_args(args_list)
    runner = runner or Runner(log=sys.stderr)
    probes = probes or HostProbes(runner)
    try:
        if args.command == "check":
            facts = check_host(probes, args.profile, core_project=args.core_project,
                               backend_service=args.backend_service, service_user=args.service_user)
            output.write(json.dumps(facts, indent=2, sort_keys=True) + "\n")
            return 0
        if args.command == "init":
            root = real_root(os.path.dirname(os.path.normpath(args.estate)), "estate parent")
            if not os.path.lexists(args.estate):
                os.mkdir(args.estate, 0o755)
            estate = Estate(str(root / os.path.basename(os.path.normpath(args.estate))), chown=chown)
            run_init(args, estate=estate, probes=probes, runner=runner, output=output,
                     input_fn=input if sys.stdin is not None and sys.stdin.isatty() else None)
            return 0
        estate = Estate(args.estate, chown=chown)
        if args.command == "soak-clock":
            run_soak_clock(args, estate=estate, runner=runner, output=output)
        elif args.command == "register":
            run_register(args, estate=estate, runner=runner, output=output)
        elif args.command == "apply-return":
            run_apply_return(args, estate=estate, runner=runner, output=output)
        elif args.command == "soak-lifecycle":
            run_soak_lifecycle(args, estate=estate, runner=runner, output=output, probes=probes)
        elif args.command == "verify":
            return 0 if run_verify(args, estate=estate, probes=probes, output=output)["ready"] else 1
        elif args.command == "embedder":
            run_embedder(args, estate=estate, output=output,
                         input_fn=input if sys.stdin is not None and sys.stdin.isatty() else None,
                         runner=runner)
        elif args.command == "digester":
            run_digester(args, estate=estate, output=output, runner=runner)
        elif args.command == "doctor":
            run_doctor(args, estate=estate, probes=probes, runner=runner, output=output)
        elif args.command == "backup":
            run_backup(args, estate=estate, runner=runner, output=output)
        elif args.command == "restore":
            run_restore(args, estate=estate, runner=runner, output=output)
        elif args.command == "resume":
            run_resume(args, estate=estate, runner=runner, output=output)
        elif args.command == "uninstall":
            run_uninstall(args, estate=estate, runner=runner, output=output)
        elif args.command == "codemap-enable":
            run_codemap_enable(args, estate=estate, runner=runner, output=output)
        elif args.command == "codemap":
            run_codemap_credential(args, estate=estate, output=output)
        return 0
    except InstallerRefused as error:
        sys.stderr.write("relaybrain install: refused: %s\n" % error)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
