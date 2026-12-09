"""Inactive S1 migration-equality tooling: legacy SQLite export, PostgreSQL import plan, equivalence, reverse export.

Nothing connects at import. SQLite is the LEGACY fixture side only (historical evidence, not a product
baseline). The importer writes only through the reviewed caller-owned bridge (lifecycle._transaction) into
the registered schema of migrations 1-3; no migration is added. The legacy journal chain and the FTS5 text
projection are exported as hashes and are NOT imported: both are named gates in docs/migration-equality.md.
A restored deployment starts denied and stays denied until a fresh trusted lifecycle snapshot is applied.
"""
import hashlib
import json
import re
import time
import uuid as _uuid
from dataclasses import dataclass

from jsonschema.exceptions import ValidationError

from ...control import Denied
from ...security import filter_normalize
from ...service import SCHEMA, validate
from .lifecycle import SnapshotRefused, _transaction, _one, config_revision
from .transaction_bridge import _NamedCursor

FORMAT = "relaybrain-legacy-control-export/1"
PLAN_FORMAT = "relaybrain-postgres-import-plan/1"
REVERSE_FORMAT = "relaybrain-postgres-reverse-export/1"

# Legacy schema census (control.py:18-25, lifecycle.py:56-60). Column order is part of the census.
CORE_TABLES = {
    "principals": ("subject", "principal", "version", "active"),
    "compartments": ("id", "deployment", "kind", "stable_id", "label", "state"),
    "grants": ("compartment", "type", "subject", "operation", "consent"),
    "state": ("key", "value"),
    "events": ("seq", "body", "previous", "digest"),
    "revisions": ("ref", "compartment", "hash", "title", "kind", "category", "deleted"),
    "lexical": ("ref", "compartment", "kind", "category", "text"),
}
LIFECYCLE_TABLES = {
    "lifecycle": ("generation", "digest", "iat", "expiry", "denied"),
    "managed_compartments": ("id",),
    "managed_grants": ("compartment", "type", "subject", "operation"),
    "group_bindings": ("id", "assertion_grp", "active"),
    # 549cc51f: the optional snapshot element shared_writers, kept per applied generation (lifecycle.py).
    "snapshot_elements": ("name", "generation"),
    "shared_writers": ("scope", "account"),
}
FTS_SHADOW = frozenset({"lexical_data", "lexical_idx", "lexical_content", "lexical_docsize", "lexical_config"})
SECTIONS = ("principals", "group_bindings", "compartments", "grants", "revisions", "lexical", "state", "lifecycle", "journal")
REVERSIBLE = ("principals", "group_bindings", "compartments", "grants", "revisions", "state", "lifecycle")
IRREVERSIBLE = {
    "journal": "legacy events use sha256(previous+body) over schema-1/2 JSON; rb_access.decisions is a typed 22-field "
               "schema-3 chain with a different digest domain and an append-only trigger. Not imported; exported as hashes.",
    "lexical": "rb_lexical.entries stores a tsvector projection recomputed from CAS bytes, not the FTS5 text; the "
               "legacy text is exported as sha256 only and the projection is re-staged from CAS by the owner.",
    "state.acl_fresh": "no PostgreSQL column; freshness is the deployment denied flag plus expiry.",
    "state.mapping_version": "legacy audit counter; PostgreSQL carries mapping_epoch (= legacy state.version) only.",
    "state.lifecycle_enabled": "always true on PostgreSQL; the legacy flag is not represented.",
    "lifecycle.denied": "forced to true on import (restore starts denied); the legacy value is not carried.",
    "lifecycle.shared_writers": "the snapshot element shared_writers (549cc51f) is derived state of ONE applied generation and "
                                "is not exported; the PostgreSQL line refuses a snapshot carrying it until a ruled migration "
                                "admits it, and a restore starts denied until a fresh snapshot is applied.",
}
REF_PATTERN = re.compile(r"[ -;=?-_a-~]+")  # PostgreSQL CHECK regexes; fullmatch so a trailing newline refuses before SQL
HEX64 = re.compile(r"[0-9a-f]{64}")
# The reviewed native v2 category vocabulary (contracts/selector-v2.schema.json $defs.filter/result/sourceGetResponse):
# a stored category outside it can never be released on either path, so the export refuses it fail-closed.
CATEGORY_PATTERN = re.compile(SCHEMA["$defs"]["filter"]["properties"]["categories"]["items"]["pattern"])
TARGET_TABLES = ("rb_authority.principal_bindings", "rb_authority.group_bindings", "rb_authority.compartments",
                 "rb_authority.managed_compartments", "rb_authority.compartment_grants", "rb_publication.heads",
                 "rb_content.revisions")
# rb_content.objects is deliberately NOT in either tuple (Q4 C5): it has no deployment_id column, so the
# "... WHERE deployment_id=%s" count shape cannot express it, and requiring the shared CAS table to be empty
# would refuse a legal import into an estate that already holds content. Its verification is the read-back below.
EMPTY_TABLES = TARGET_TABLES + ("rb_lexical.entries",)
# The store makes one base compartment (the fixed shared area of 0017, 'rb:shared') for every deployment, so a freshly
# bootstrapped target is never without one and no legacy export carries one: the import neither requires its absence nor counts it.
IMPORT_BASE_KIND_TABLES = ("rb_authority.compartments",)

# Q5, PROVISIONAL and ONE-WAY (pending an owner ruling): a migrated revision id is a deterministic v5 UUID over
# this namespace, never uuid4 - plan_import is a pure replayable function whose output apply_plan re-derives and
# compares byte-for-byte, and a random id would break that control outright. Changing this constant after any
# import has run orphans every chunk keyed on the old id. Derived once as
# uuid5(uuid.NAMESPACE_URL, "urn:relaybrain:rb_content.revisions:legacy-import") and written here as a literal.
REVISION_NAMESPACE = _uuid.UUID("b06150d8-c472-5175-93bd-3210c240e743")
# Q6: the CAS table is shared and deployment-unscoped, so the write is conflict-free (mirroring cas.py:16-19)
# and apply_plan reads every planned digest back; DO NOTHING alone would silently accept a divergent stored row.
OBJECT_SQL = ("INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES(%s,%s,NULL)"
              " ON CONFLICT (digest) DO NOTHING")
OBJECT_READBACK_SQL = "SELECT digest,byte_length FROM rb_content.objects WHERE digest = ANY(%s)"
# created_at is an explicit NULL (Q4 C4): the import clock is not the content's provenance.
REVISION_SQL = ("INSERT INTO rb_content.revisions(deployment_id,id,ref,publication_version,content_sha256,created_at)"
                " VALUES(%s,%s,%s,%s,%s,NULL)")

# Post-import write surfaces that PostgreSQL can hold and legacy SQLite cannot represent at all
# (contract :57). reverse_export measured only rb_access.decisions and rb_access.chain_heads, so a whole
# generation could be built, chunked, embedded and activated after import and rollback_decision would
# still answer matched-restore. Every name and its deployment column below was read off the schema.
# Deployment-scoped: the "... WHERE deployment_id=%s" count shape above expresses them exactly.
SCOPED_WRITE_TABLES = ("rb_lexical.entries",              # sql/0008_lexical_capability.sql:4  (deployment_id :5)
                       "rb_content.revisions",            # sql/0012_revisions_and_chunks.sql:40 (deployment_id :41)
                       "rb_model.chunks",                 # sql/0012_revisions_and_chunks.sql:62 (deployment_id :63)
                       "rb_model.processing_generations", # sql/0011_generations.sql:13 (deployment_id :14)
                       "rb_model.vector_artifacts",       # sql/0011_generations.sql:60 (deployment_id :61)
                       "rb_model.generation_heads",       # sql/0011_generations.sql:80 (deployment_id :81)
                       "rb_model.rollback_preparations",  # sql/0011_generations.sql:94 (deployment_id :95)
                       "rb_model.projections",            # sql/0013_projections.sql:30 (deployment_id :31)
                       "rb_lexical.lexical_chunks",       # sql/0018_lexical_chunks.sql:15 (deployment_id :16)
                       # E580, defence in depth: every note today also adds a head (a reversible section) and a content
                       # revision (counted above), so these two change no verdict now; they refuse a note or link row
                       # that a later write path might add without either.
                       "rb_notes.notes",                  # sql/0017_notes.sql:107 (deployment_id :108)
                       "rb_notes.links")                  # sql/0017_notes.sql:135 (deployment_id :136)
# Q7, PROVISIONAL (pending an owner ruling): these three carry NO deployment column, so the scoped shape
# cannot express them and nothing in the schema attributes a row to a deployment. A shared estate may
# legitimately hold another deployment's content digests and jobs, so a global count here is DISCLOSED,
# never decisive: it is counted, digested and reported in the matched-restore verdict as an explicitly
# named unmeasured boundary. Deciding it (refuse on a non-zero global count, or add attribution) is a
# later owner-ruled change; this slice does not decide it.
UNSCOPED_WRITE_TABLES = ("rb_content.objects",  # sql/0009_content_and_jobs.sql:7  (no deployment column)
                         "rb_jobs.outbox",      # sql/0009_content_and_jobs.sql:16 (no deployment column)
                         "rb_jobs.jobs")        # sql/0009_content_and_jobs.sql:24 (no deployment column)
# Deployment-scoped, post-import-writable, and NOT measured by rollback_decision: nothing here counts
# them and no reversible export section reconstructs them, so a row written in one of these after the
# import still yields matched-restore. The schema holds 36 tables, 32 of them deployment-scoped; six are
# reconstructed by the REVERSIBLE sections and compared by section hash, rb_authority.lifecycle_checkpoints
# is covered by the deployment-drift check, rb_access.decisions and rb_access.chain_heads are the two
# original signals, SCOPED_WRITE_TABLES adds eleven (rb_model.projections since 0013, N2; rb_lexical.lexical_chunks
# since 0018, N5; the note and link tables of 0017 since owner ruling E580), and these twelve
# are the remainder (the erasure journal of 0014, the rollback verification journal of 0015 and the Governor's
# proposal, replay and write-ledger journals of 0019 since those were registered: journals of acts on the restored
# store, not content the import wrote). They are named so the
# verdict can PRINT that boundary instead of leaving an operator to infer it from the document. Naming them
# changes no refusal behaviour; measuring them would, and that is an owner decision, not this slice's.
UNMEASURED_SCOPED_TABLES = ("rb_access.channel_samples",     # sql/0004_channel_samples.sql:2 (deployment_id :3)
                            "rb_authority.lifecycle_logins", # sql/0005_lifecycle_capabilities.sql:4 (deployment_id :6)
                            "rb_access.channel_logins",      # sql/0006_channel_capability.sql:2 (deployment_id :4)
                            "rb_access.native_logins",       # sql/0007_native_capabilities.sql:2 (deployment_id :3)
                            "rb_provider.configs",           # sql/0010_provider_configs.sql:12 (deployment_id :13)
                            "rb_provider.digestion_settings", # sql/0030_provider_kinds_and_digestion_settings.sql (deployment_id)
                            "rb_documents.large_media_chunks",  # sql/0031_erasure_extension_and_quotas.sql:67 (deployment_id :68)
                            "rb_documents.quota_policies",      # sql/0031_erasure_extension_and_quotas.sql:111 (deployment_id :112)
                            "rb_documents.project_quotas",      # sql/0031_erasure_extension_and_quotas.sql:123 (deployment_id :124)
                            "rb_documents.account_daily_usage", # sql/0031_erasure_extension_and_quotas.sql:133 (deployment_id :134)
                            "rb_erasure.requests",           # sql/0014_erasure.sql:35 (deployment_id :36)
                            "rb_erasure.steps",              # sql/0014_erasure.sql:52 (deployment_id :53)
                            "rb_erasure.horizons",           # sql/0014_erasure.sql:68 (deployment_id :69)
                            "rb_model.rollback_verifications",  # sql/0015_rollback_verifier.sql:33 (deployment_id :34)
                            "rb_governor.proposals",         # sql/0019_governor.sql:38 (deployment_id :39)
                            "rb_governor.jti",               # sql/0019_governor.sql:110 (deployment_id :111)
                            "rb_governor.ledger",            # sql/0019_governor.sql:120 (deployment_id :121)
                            "rb_documents.documents",        # sql/0022_documents.sql:50 (deployment_id :51)
                            "rb_governor.document_proposals",  # sql/0022_documents.sql:88 (deployment_id :89)
                            "rb_authority.shared_writer_generations",  # sql/0027
                            "rb_authority.shared_writers",             # sql/0027
                            "rb_governor.kf_proposals",                # sql/0027
                            "rb_archive.cutover_manifests",            # sql/0027
                            "rb_archive.legacy_sqlite_events",         # sql/0027
                            "rb_archive.legacy_sqlite_write_proposals",
                            "rb_import.sessions",            # sql/0033_vault_import_map.sql:48 (deployment_id :49)
                            "rb_import.ref_map")             # sql/0033_vault_import_map.sql:164 (deployment_id :165)
# The only members of SCOPED_WRITE_TABLES the import writes itself, so the only ones whose refusal baseline
# is the plan's planned count rather than zero. Named explicitly rather than inferred from a defaulted
# plan["counts"] lookup: that default was silent in two directions - a plan missing the planned count would
# have quietly become a zero baseline and refused every legal restore with no diagnostic, and any future
# member of SCOPED_WRITE_TABLES that happened to appear in plan["counts"] would have quietly adopted it as
# a baseline. Both are now explicit; a missing required baseline refuses fail-closed.
IMPORT_WRITTEN_SCOPED_TABLES = ("rb_content.revisions",)     # written by REVISION_SQL above
# The remaining coverage groups, so the verdict can carry a COMPLETE partition of the deployment-scoped
# schema rather than only its gaps. A table missing from every group is the defect this exists to stop.
# Reconstructed by a REVERSIBLE section and compared section-by-section in round_trip: a post-import write
# here makes the reverse export diverge, so rollback_decision refuses on the lossless branch before any
# write counter is read. That is coverage by a different mechanism, not by counting.
SECTION_HASH_SCOPED_TABLES = ("rb_authority.principal_bindings",   # sql/0001_authority.sql:14 (deployment_id :15)
                              "rb_authority.group_bindings",       # sql/0001_authority.sql:22 (deployment_id :23)
                              "rb_authority.compartments",         # sql/0001_authority.sql:29 (deployment_id :31)
                              "rb_authority.compartment_grants",   # sql/0001_authority.sql:38 (deployment_id :39)
                              "rb_authority.managed_compartments", # sql/0002_lifecycle.sql:10 (deployment_id :11)
                              "rb_publication.heads")              # sql/0003_access.sql:4 (deployment_id :5)
DRIFT_COVERED_SCOPED_TABLES = ("rb_authority.lifecycle_checkpoints",)  # sql/0002_lifecycle.sql:16 (deployment_id :17)
SIGNAL_SCOPED_TABLES = ("rb_access.decisions",     # sql/0003_access.sql:39 (deployment_id :40)
                        "rb_access.chain_heads")   # sql/0003_access.sql:32 (deployment_id :33)
# Every deployment-scoped table in the registered schema at migration 19, written out independently of the
# groups above rather than derived from their union - a census derived from what it checks cannot fail, and
# this one must be able to. rollback_decision refuses unless the groups partition it exactly, so a table a
# later migration adds surfaces as unclassified and REFUSES instead of silently vanishing from the verdict.
SCOPED_TABLE_CENSUS = ("rb_authority.principal_bindings", "rb_authority.group_bindings",        # sql/0001:14,22
                       "rb_authority.compartments", "rb_authority.compartment_grants",          # sql/0001:29,38
                       "rb_authority.managed_compartments", "rb_authority.lifecycle_checkpoints",  # sql/0002:10,16
                       "rb_publication.heads", "rb_access.chain_heads", "rb_access.decisions",  # sql/0003:4,32,39
                       "rb_access.channel_samples",                                             # sql/0004:2
                       "rb_authority.lifecycle_logins",                                         # sql/0005:4
                       "rb_access.channel_logins",                                              # sql/0006:2
                       "rb_access.native_logins",                                               # sql/0007:2
                       "rb_lexical.entries",                                                    # sql/0008:4
                       "rb_provider.configs",                                                   # sql/0010:12
                       "rb_provider.digestion_settings",                                        # sql/0030
                       "rb_model.processing_generations", "rb_model.vector_artifacts",          # sql/0011:13,60
                       "rb_model.generation_heads", "rb_model.rollback_preparations",           # sql/0011:80,94
                       "rb_content.revisions", "rb_model.chunks",                               # sql/0012:40,62
                       "rb_model.projections",                                                  # sql/0013:30
                       "rb_erasure.requests", "rb_erasure.steps", "rb_erasure.horizons",        # sql/0014:35,52,68
                       "rb_model.rollback_verifications",                                       # sql/0015:33
                       "rb_notes.notes", "rb_notes.links",                                      # sql/0017:107,135
                       "rb_lexical.lexical_chunks",                                             # sql/0018:15
                       "rb_governor.proposals", "rb_governor.jti", "rb_governor.ledger",        # sql/0019:38,110,120
                       "rb_documents.documents", "rb_governor.document_proposals",              # sql/0022:50,88
                       "rb_documents.large_media_chunks", "rb_documents.quota_policies",        # sql/0031:67,111
                       "rb_documents.project_quotas", "rb_documents.account_daily_usage",       # sql/0031:123,133
                       "rb_authority.shared_writer_generations", "rb_authority.shared_writers",  # sql/0027
                       "rb_governor.kf_proposals",                                # sql/0027
                       "rb_archive.cutover_manifests", "rb_archive.legacy_sqlite_events",
                       "rb_archive.legacy_sqlite_write_proposals",              # sql/0022:50,88
                       "rb_import.sessions", "rb_import.ref_map")               # sql/0033:48,164


class MigrationRefused(ValueError):
    """Fail-closed refusal; nothing was written."""


def _require(ok, reason):
    if not ok:
        raise MigrationRefused(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest_of(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _bool(value):
    _require(value in (0, 1, True, False), "boolean domain")
    return bool(value)


def _int(value):
    _require(type(value) is int, "integer domain")
    return value


def _text(value, *, required=False):
    _require(type(value) is str or (value is None and not required), "text domain")
    return value


def _sorted(rows, *keys):
    return sorted(rows, key=lambda row: tuple("" if row[k] is None else str(row[k]) for k in keys))


def _bounded(value, maximum):
    return type(value) is str and 1 <= len(value) <= maximum


def _category(value, where):
    _require(type(value) is str and len(value) <= 128 and CATEGORY_PATTERN.fullmatch(value) is not None,
             "non-conforming legacy category in " + where + " (outside the v2 contract vocabulary)")
    return value


# ---------------------------------------------------------------- legacy reader

def census(connection):
    """Whitelist census of the legacy SQLite schema; any unknown table or column drift refuses."""
    present = {}
    for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        if name in FTS_SHADOW:
            continue
        _require(name in CORE_TABLES or name in LIFECYCLE_TABLES, "unknown legacy table: " + name)
        expected = CORE_TABLES.get(name) or LIFECYCLE_TABLES[name]
        columns = tuple(row[1] for row in connection.execute("PRAGMA table_info(" + name + ")").fetchall())
        _require(columns == expected, "legacy column drift: " + name)
        present[name] = list(columns)
    for name in CORE_TABLES:
        _require(name in present, "missing legacy table: " + name)
    return {name: present[name] for name in sorted(present)}


def _journal(connection):
    events = []
    previous = ""
    valid = True
    for seq, body, prev, digest in connection.execute("SELECT seq,body,previous,digest FROM events ORDER BY seq").fetchall():
        computed = hashlib.sha256((prev + body).encode()).hexdigest()
        if prev != previous or computed != digest:
            valid = False
        kind = action = None
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            kind, action = parsed.get("kind"), parsed.get("action")
        else:
            valid = False
        events.append({"seq": _int(seq), "previous": prev, "digest": digest, "body_sha256": _sha(body),
                       "kind": kind if type(kind) is str and len(kind) <= 32 else None,
                       "action": action if type(action) is str and len(action) <= 32 else None})
        previous = digest
    return {"count": len(events), "head_digest": previous, "chain_valid": valid, "events": events}


def _cas_length(cas, content_hash):
    if cas is None or type(content_hash) is not str or not HEX64.fullmatch(content_hash):
        return None
    try:
        with open(str(cas) + "/" + content_hash, "rb") as file:
            data = file.read(16777217)
    except OSError:
        return None
    if len(data) > 16777216 or hashlib.sha256(data).hexdigest() != content_hash:
        return None
    return len(data)


def export_legacy(connection, *, cas=None):
    """Canonical, deterministic, secret-free export of legacy control state with per-section hashes.

    Event bodies and FTS5 text never leave SQLite: only their sha256. Optional cas supplies byte_length for
    revisions (verified against the content hash); without it byte_length is None and heads cannot import.
    """
    present = census(connection)
    has = present.__contains__
    principals = _sorted([{"subject": _text(s, required=True), "principal": _text(p, required=True), "version": _int(v), "active": _bool(a)}
                          for s, p, v, a in connection.execute("SELECT subject,principal,version,active FROM principals").fetchall()], "subject")
    groups = _sorted([{"id": _text(i, required=True), "assertion_grp": _text(g, required=True), "active": _bool(a)}
                      for i, g, a in connection.execute("SELECT id,assertion_grp,active FROM group_bindings").fetchall()], "id") if has("group_bindings") else []
    managed_c = {r[0] for r in connection.execute("SELECT id FROM managed_compartments").fetchall()} if has("managed_compartments") else set()
    managed_g = {tuple(r) for r in connection.execute("SELECT compartment,type,subject,operation FROM managed_grants").fetchall()} if has("managed_grants") else set()
    compartments = _sorted([{"id": _text(i, required=True), "deployment": _text(d), "kind": _text(k), "stable_id": _text(s), "label": _text(l),
                             "state": _text(st), "managed": i in managed_c}
                            for i, d, k, s, l, st in connection.execute("SELECT id,deployment,kind,stable_id,label,state FROM compartments").fetchall()], "id")
    grants = _sorted([{"compartment": _text(c), "type": _text(t), "subject": _text(s), "operation": _text(o), "consent": _text(k),
                       "managed": (c, t, s, o) in managed_g}
                      for c, t, s, o, k in connection.execute("SELECT compartment,type,subject,operation,consent FROM grants").fetchall()],
                     "compartment", "type", "subject", "operation")
    revisions = _sorted([{"ref": _text(r, required=True), "compartment": _text(c), "hash": _text(h), "title": _text(t), "kind": _text(k),
                          "category": _category(g, "revisions " + str(r)), "deleted": _bool(d), "byte_length": _cas_length(cas, h)}
                         for r, c, h, t, k, g, d in connection.execute("SELECT ref,compartment,hash,title,kind,category,deleted FROM revisions").fetchall()], "ref")
    by_ref = {r["ref"]: r["hash"] for r in revisions}
    lexical = _sorted([{"ref": _text(r, required=True), "compartment": _text(c), "kind": _text(k), "category": _category(g, "lexical " + str(r)),
                        "text_sha256": _sha(_text(t, required=True)), "text_matches_revision": by_ref.get(r) == _sha(t)}
                       for r, c, k, g, t in connection.execute("SELECT ref,compartment,kind,category,text FROM lexical").fetchall()],
                      "ref", "compartment", "kind", "category", "text_sha256")
    state = {}
    for key, value in connection.execute("SELECT key,value FROM state").fetchall():
        state[_text(key, required=True)] = _int(value)
    lifecycle = None
    if has("lifecycle"):
        rows = connection.execute("SELECT generation,digest,iat,expiry,denied FROM lifecycle").fetchall()
        _require(len(rows) == 1, "legacy lifecycle row count")
        g, d, i, e, n = rows[0]
        lifecycle = {"generation": _int(g), "digest": _text(d, required=True), "iat": _int(i), "expiry": _int(e), "denied": _bool(n)}
    export = {"format": FORMAT, "census": present, "principals": principals, "group_bindings": groups, "compartments": compartments,
              "grants": grants, "revisions": revisions, "lexical": lexical, "state": state, "lifecycle": lifecycle, "journal": _journal(connection)}
    export["section_hashes"] = {name: digest_of(export[name]) for name in SECTIONS}
    export["digest"] = digest_of(export["section_hashes"])
    return export


def verify_export(export):
    _require(type(export) is dict and export.get("format") == FORMAT, "export format")
    _require(all(name in export for name in SECTIONS), "export sections")
    hashes = {name: digest_of(export[name]) for name in SECTIONS}
    _require(export.get("section_hashes") == hashes, "export section hash mismatch")
    _require(export.get("digest") == digest_of(hashes), "export digest mismatch")
    return export["digest"]


# ---------------------------------------------------------------- import plan

@dataclass(frozen=True)
class DeploymentMapping:
    """Explicit legacy deployment text -> bootstrapped PostgreSQL deployment; nothing is inferred."""
    legacy_deployment: str
    id: str
    issuer: str
    audience: str


def plan_import(export, mapping, *, config_version=None):
    """Pure validation and statement planning; refuses before any SQL. Stable IDs are carried literally."""
    verify_export(export)
    _require(type(mapping) is DeploymentMapping, "mapping type")
    _require(all(type(v) is str and v for v in (mapping.legacy_deployment, mapping.id, mapping.issuer, mapping.audience)), "mapping fields")
    try:
        deployment = str(_uuid.UUID(mapping.id))
    except ValueError:
        raise MigrationRefused("mapping deployment uuid") from None
    _require(deployment == mapping.id, "mapping deployment uuid canonical form")
    state = export["state"]
    for key in ("version", "acl_version", "mapping_version", "acl_fresh", "lifecycle_enabled"):
        _require(type(state.get(key)) is int and state[key] >= 0, "state counter: " + key)
    _require(state["lifecycle_enabled"] == 1, "legacy lifecycle_enabled must be 1: raw-group grant semantics are not importable")
    _require(export["journal"]["chain_valid"] is True, "legacy journal chain invalid")

    principal_ids = set()
    subjects = set()
    for p in export["principals"]:
        _require(_bounded(p["subject"], 256) and _bounded(p["principal"], 256), "principal bounds")
        _require(type(p["version"]) is int and p["version"] >= 0 and type(p["active"]) is bool, "principal domain")
        _require(p["principal"] not in principal_ids and p["subject"] not in subjects, "principal uniqueness")
        principal_ids.add(p["principal"])
        subjects.add(p["subject"])
    group_ids = set()
    group_claims = set()
    for g in export["group_bindings"]:
        _require(_bounded(g["id"], 256) and _bounded(g["assertion_grp"], 256) and type(g["active"]) is bool, "group binding bounds")
        _require(g["id"] not in group_ids and g["assertion_grp"] not in group_claims, "group binding uniqueness")
        group_ids.add(g["id"])
        group_claims.add(g["assertion_grp"])
    compartment_ids = set()
    stable = set()
    for c in export["compartments"]:
        try:
            _require(c["id"] == str(_uuid.UUID(c["id"])), "compartment id canonical uuid")
        except (ValueError, TypeError, AttributeError):
            raise MigrationRefused("compartment id canonical uuid") from None
        _require(c["deployment"] == mapping.legacy_deployment, "unknown deployment mapping: " + str(c["deployment"]))
        _require(c["kind"] in ("personal", "project", "group"), "unknown compartment kind: " + str(c["kind"]))
        _require(c["state"] in ("pending", "active", "disabled"), "unknown compartment state: " + str(c["state"]))
        _require(_bounded(c["stable_id"], 256) and _bounded(c["label"], 256), "compartment bounds")
        _require(c["id"] not in compartment_ids and (c["kind"], c["stable_id"]) not in stable, "compartment uniqueness")
        compartment_ids.add(c["id"])
        stable.add((c["kind"], c["stable_id"]))

    lifecycle = export["lifecycle"]
    generation = 0
    checkpoint = None
    if lifecycle is not None:
        _require(all(type(lifecycle[k]) is int for k in ("generation", "iat", "expiry")) and type(lifecycle["denied"]) is bool, "lifecycle domain")
        _require(lifecycle["generation"] >= 0, "lifecycle generation")
        generation = lifecycle["generation"]
        if generation > 0:
            _require(config_version is not None, "lifecycle checkpoint needs the source config revision")
            try:
                revision = config_revision(config_version)
            except SnapshotRefused:
                raise MigrationRefused("config revision admission") from None
            _require(type(lifecycle["digest"]) is str and HEX64.fullmatch(lifecycle["digest"]) is not None, "lifecycle digest")
            _require(lifecycle["iat"] > 0 and lifecycle["expiry"] >= lifecycle["iat"], "lifecycle timestamps")
            checkpoint = {"digest": lifecycle["digest"], "iat": lifecycle["iat"], "config_version": revision}

    grant_rows = []
    seen_grants = set()
    for g in export["grants"]:
        _require(g["compartment"] in compartment_ids, "grant on unknown compartment")
        _require(g["type"] in ("user", "group"), "unknown grant type: " + str(g["type"]))
        _require(g["operation"] in ("read", "write"), "unknown grant operation: " + str(g["operation"]))
        _require(_bounded(g["consent"], 256) and _bounded(g["subject"], 256), "grant bounds")
        if g["type"] == "user":
            _require(g["subject"] in principal_ids, "grant to unbound user subject: " + g["subject"])
        else:
            _require(g["subject"] in group_ids, "grant to unknown group: " + g["subject"])
        key = (g["compartment"], g["type"], g["subject"], g["operation"])
        _require(key not in seen_grants, "grant uniqueness")
        seen_grants.add(key)
        _require(type(g["managed"]) is bool, "grant managed flag")
        if g["managed"]:
            _require(generation > 0, "managed grant without a lifecycle generation")
        grant_rows.append(g)

    head_rows = []
    for r in export["revisions"]:
        _require(_bounded(r["ref"], 512) and REF_PATTERN.fullmatch(r["ref"]) is not None, "revision ref bounds: " + str(r["ref"])[:64])
        _require(r["compartment"] in compartment_ids, "revision on unknown compartment")
        _require(type(r["hash"]) is str and HEX64.fullmatch(r["hash"]) is not None, "revision hash")
        _require(type(r["title"]) is str and len(r["title"]) <= 1024, "revision title")
        _require(r["kind"] in ("code", "docs", "data"), "unknown revision kind: " + str(r["kind"]))
        _category(r["category"], "revisions " + r["ref"])
        _require(type(r["deleted"]) is bool, "revision deleted flag")
        _require(type(r["byte_length"]) is int and 0 <= r["byte_length"] <= 16777216, "byte_length unavailable for " + r["ref"] + " (schema gate: legacy revisions carry no length)")
        head_rows.append(r)

    # One commitment per DISTINCT digest. The export is caller-supplied JSON: two refs carrying the same hash
    # with different lengths is a self-inconsistent export and refuses here, before any statement exists.
    object_lengths = {}
    for r in head_rows:
        _require(object_lengths.setdefault(r["hash"], r["byte_length"]) == r["byte_length"],
                 "object length disagreement for digest " + r["hash"])
    content_objects = [{"digest": digest, "byte_length": object_lengths[digest]} for digest in sorted(object_lengths)]

    statements = []
    for p in export["principals"]:
        statements.append(("INSERT INTO rb_authority.principal_bindings(deployment_id,assertion_subject,principal_id,active,mapping_version) VALUES(%s,%s,%s,%s,%s)",
                           (deployment, p["subject"], p["principal"], p["active"], p["version"])))
    for g in export["group_bindings"]:
        statements.append(("INSERT INTO rb_authority.group_bindings(deployment_id,group_id,assertion_group,active) VALUES(%s,%s,%s,%s)",
                           (deployment, g["id"], g["assertion_grp"], g["active"])))
    managed_count = 0
    for c in export["compartments"]:
        statements.append(("INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state) VALUES(%s,%s,%s,%s,%s,%s)",
                           (c["id"], deployment, c["kind"], c["stable_id"], c["label"], c["state"])))
        if c["managed"]:
            managed_count += 1
            statements.append(("INSERT INTO rb_authority.managed_compartments(deployment_id,compartment_id) VALUES(%s,%s)", (deployment, c["id"])))
    for g in grant_rows:
        provenance = "lifecycle" if g["managed"] else "operator"
        statements.append(("INSERT INTO rb_authority.compartment_grants(deployment_id,compartment_id,subject_type,subject_id,operation,provenance,consent_ref,managed_generation,user_id,group_id) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                           (deployment, g["compartment"], g["type"], g["subject"], g["operation"], provenance, g["consent"],
                            generation if g["managed"] else None, g["subject"] if g["type"] == "user" else None, g["subject"] if g["type"] == "group" else None)))
    # Q4 order: objects (4) -> heads (5) -> revisions (6). media_type is NULL; the legacy schema has no such
    # column and inventing one would be fabrication.
    for obj in content_objects:
        statements.append((OBJECT_SQL, (obj["digest"], obj["byte_length"])))
    for r in head_rows:
        statements.append(("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                           (deployment, r["ref"], r["compartment"], r["hash"], r["byte_length"], r["title"], r["kind"], r["category"], 1, r["deleted"])))
    # One revision per imported head, including a tombstoned one (Q4 section 2: no tombstone value is carried).
    # publication_version is the literal 1, the same version the head above is written at.
    for r in sorted(head_rows, key=lambda row: row["ref"]):
        name = deployment + "\x00" + r["ref"] + "\x00" + str(1)
        # created_at is the literal NULL in REVISION_SQL, so no value is bound for it (five placeholders, five values).
        statements.append((REVISION_SQL, (deployment, str(_uuid.uuid5(REVISION_NAMESPACE, name)), r["ref"], 1, r["hash"])))
    expiry = lifecycle["expiry"] if (lifecycle is not None and generation > 0) else 0
    # Restore starts denied: denied=true is literal, never a parameter.
    statements.append(("UPDATE rb_authority.deployments SET authority_generation=%s,mapping_epoch=%s,acl_epoch=%s,authority_expires_at=to_timestamp(%s),denied=true WHERE id=%s",
                       (generation, state["version"], state["acl_version"], expiry, deployment)))
    if checkpoint is not None:
        statements.append(("UPDATE rb_authority.lifecycle_checkpoints SET snapshot_digest=%s,last_iat=to_timestamp(%s),source_config_version=%s,initialized=true WHERE deployment_id=%s",
                           (checkpoint["digest"], checkpoint["iat"], checkpoint["config_version"], deployment)))
    counts = {"rb_authority.principal_bindings": len(export["principals"]), "rb_authority.group_bindings": len(export["group_bindings"]),
              "rb_authority.compartments": len(export["compartments"]), "rb_authority.managed_compartments": managed_count,
              "rb_authority.compartment_grants": len(grant_rows), "rb_publication.heads": len(head_rows),
              "rb_content.revisions": len(head_rows)}
    return {"format": PLAN_FORMAT, "export_digest": export["digest"],
            "deployment": {"id": deployment, "issuer": mapping.issuer, "audience": mapping.audience, "legacy_deployment": mapping.legacy_deployment,
                           "denied": True, "authority_generation": generation, "mapping_epoch": state["version"], "acl_epoch": state["acl_version"],
                           "checkpoint_initialized": checkpoint is not None},
            "statements": statements, "counts": counts, "content_objects": content_objects,
            "not_imported": {"journal": {"events": export["journal"]["count"], "head_digest": export["journal"]["head_digest"], "reason": IRREVERSIBLE["journal"]},
                             "lexical": {"entries": len(export["lexical"]), "refs": sorted({row["ref"] for row in export["lexical"]}), "reason": IRREVERSIBLE["lexical"]},
                             "state": {k: {"value": state[k], "reason": IRREVERSIBLE["state." + k]} for k in ("acl_fresh", "mapping_version", "lifecycle_enabled")},
                             "lifecycle.denied": {"value": None if lifecycle is None else lifecycle["denied"], "reason": IRREVERSIBLE["lifecycle.denied"]}}}


def _import_count(c, table, deployment):
    """The rows of one deployment in a target table that the import itself concerns (base compartments left out)."""
    if table in IMPORT_BASE_KIND_TABLES:
        return sum(1 for r in _all(c, "SELECT kind FROM " + table + " WHERE deployment_id=%s", (deployment,)) if r["kind"] != "base")
    return _one(c, "SELECT count(*) AS n FROM " + table + " WHERE deployment_id=%s", (deployment,))["n"]


def apply_plan(connection, export, mapping, *, config_version=None, expected_plan=None):
    """Owner-only import through the reviewed bridge into a freshly bootstrapped, empty, denied deployment.

    Statements are never taken from the caller: the plan is re-derived here from the verified export. An
    optional expected_plan (e.g. a persisted plan.json) must equal the re-derived plan or nothing runs.
    """
    plan = plan_import(export, mapping, config_version=config_version)
    if expected_plan is not None:
        _require(type(expected_plan) is dict and expected_plan.get("export_digest") == plan["export_digest"], "expected plan is not bound to this export")
        _require(canonical(expected_plan) == canonical(plan), "expected plan does not match the plan re-derived from the verified export")
    target = plan["deployment"]
    _require(target["denied"] is True, "plan must leave the deployment denied")
    deployment = target["id"]
    with _transaction(connection) as c:
        row = _one(c, "SELECT issuer,audience,authority_generation,mapping_epoch,acl_epoch,denied FROM rb_authority.deployments WHERE id=%s FOR UPDATE", (deployment,))
        _require(row is not None, "missing explicit bootstrap")
        _require(row["issuer"] == target["issuer"] and row["audience"] == target["audience"], "configured identity mismatch")
        _require(row["authority_generation"] == 0 and row["mapping_epoch"] == 0 and row["acl_epoch"] == 0 and row["denied"] is True, "target deployment is not freshly bootstrapped")
        checkpoint = _one(c, "SELECT initialized FROM rb_authority.lifecycle_checkpoints WHERE deployment_id=%s FOR UPDATE", (deployment,))
        _require(checkpoint is not None and checkpoint["initialized"] is False, "checkpoint must be uninitialized")
        for table in EMPTY_TABLES:
            _require(_import_count(c, table, deployment) == 0, "target not empty: " + table)
        for sql, params in plan["statements"]:
            c.execute(sql, params)
        for table in TARGET_TABLES:
            _require(_import_count(c, table, deployment) == plan["counts"][table], "row count after import: " + table)
        # Q6: rb_content.objects carries no deployment_id, so it cannot be counted by the shape above. Read every
        # planned digest back instead and refuse unless the stored lengths equal the planned ones - the only check
        # that notices ON CONFLICT DO NOTHING having swallowed a divergent pre-existing row.
        planned = {obj["digest"]: obj["byte_length"] for obj in plan["content_objects"]}
        if planned:
            stored = {row["digest"]: row["byte_length"] for row in _all(c, OBJECT_READBACK_SQL, (sorted(planned),))}
            _require(stored == planned, "content object commitment after import")
        after = _one(c, "SELECT denied,authority_generation FROM rb_authority.deployments WHERE id=%s", (deployment,))
        _require(after is not None and after["denied"] is True and after["authority_generation"] == target["authority_generation"], "restore must start denied")
    return {"applied": True, "deployment": deployment, "counts": dict(plan["counts"]), "denied": True, "export_digest": plan["export_digest"], "plan": plan}


# ---------------------------------------------------------------- reverse export and rollback

def _rows(cursor):
    named = _NamedCursor(cursor)
    out = []
    while True:
        row = named.fetchone()
        if row is None:
            return out
        out.append(row)


def _all(cursor, sql, args):
    cursor.execute(sql, args)
    return _rows(cursor)


def reverse_export(connection, mapping):
    """Canonical reverse export of the reversible sections from PostgreSQL, plus post-import write evidence."""
    _require(type(mapping) is DeploymentMapping, "mapping type")
    deployment = str(_uuid.UUID(mapping.id))
    with _transaction(connection) as c:
        d = _one(c, "SELECT issuer,audience,authority_generation,mapping_epoch,acl_epoch,extract(epoch FROM authority_expires_at)::bigint AS expiry,denied FROM rb_authority.deployments WHERE id=%s", (deployment,))
        _require(d is not None, "missing deployment")
        _require(d["issuer"] == mapping.issuer and d["audience"] == mapping.audience, "configured identity mismatch")
        cp = _one(c, "SELECT snapshot_digest,extract(epoch FROM last_iat)::bigint AS iat,initialized FROM rb_authority.lifecycle_checkpoints WHERE deployment_id=%s", (deployment,))
        _require(cp is not None, "missing checkpoint")
        principals = _sorted([{"subject": r["assertion_subject"], "principal": r["principal_id"], "version": r["mapping_version"], "active": r["active"]}
                              for r in _all(c, "SELECT assertion_subject,principal_id,mapping_version,active FROM rb_authority.principal_bindings WHERE deployment_id=%s", (deployment,))], "subject")
        groups = _sorted([{"id": r["group_id"], "assertion_grp": r["assertion_group"], "active": r["active"]}
                          for r in _all(c, "SELECT group_id,assertion_group,active FROM rb_authority.group_bindings WHERE deployment_id=%s", (deployment,))], "id")
        managed = {str(r["compartment_id"]) for r in _all(c, "SELECT compartment_id FROM rb_authority.managed_compartments WHERE deployment_id=%s", (deployment,))}
        # A base compartment (the fixed shared area of 0017, 'rb:shared') is made by the store for every deployment and exists in
        # no legacy export: the reverse export of the imported sections leaves it out.
        compartments = _sorted([{"id": str(r["id"]), "deployment": mapping.legacy_deployment, "kind": r["kind"], "stable_id": r["stable_id"], "label": r["label"],
                                 "state": r["state"], "managed": str(r["id"]) in managed}
                                for r in _all(c, "SELECT id,kind,stable_id,label,state FROM rb_authority.compartments WHERE deployment_id=%s", (deployment,))
                                if r["kind"] != "base"], "id")
        grants = _sorted([{"compartment": str(r["compartment_id"]), "type": r["subject_type"], "subject": r["subject_id"], "operation": r["operation"],
                           "consent": r["consent_ref"], "managed": r["provenance"] == "lifecycle"}
                          for r in _all(c, "SELECT compartment_id,subject_type,subject_id,operation,consent_ref,provenance FROM rb_authority.compartment_grants WHERE deployment_id=%s", (deployment,))],
                         "compartment", "type", "subject", "operation")
        revisions = _sorted([{"ref": r["ref"], "compartment": str(r["compartment_id"]), "hash": r["content_sha256"], "title": r["title"], "kind": r["kind"],
                              "category": r["category"], "deleted": r["tombstoned"], "byte_length": r["byte_length"]}
                             for r in _all(c, "SELECT ref,compartment_id,content_sha256,byte_length,title,kind,category,tombstoned FROM rb_publication.heads WHERE deployment_id=%s", (deployment,))], "ref")
        decisions = _one(c, "SELECT count(*) AS n FROM rb_access.decisions WHERE deployment_id=%s", (deployment,))["n"]
        chain = _one(c, "SELECT coalesce(max(sequence),0) AS n FROM rb_access.chain_heads WHERE deployment_id=%s", (deployment,))["n"]
        scoped_writes = {t: _one(c, "SELECT count(*) AS n FROM " + t + " WHERE deployment_id=%s", (deployment,))["n"]
                         for t in SCOPED_WRITE_TABLES}
        # Q7: no deployment column exists on these, so the count is global and unattributable by construction.
        unscoped_writes = {t: _one(c, "SELECT count(*) AS n FROM " + t)["n"] for t in UNSCOPED_WRITE_TABLES}
    lifecycle = None
    if cp["initialized"] is True:
        lifecycle = {"generation": d["authority_generation"], "digest": cp["snapshot_digest"], "iat": cp["iat"], "expiry": d["expiry"]}
    reverse = {"format": REVERSE_FORMAT, "principals": principals, "group_bindings": groups, "compartments": compartments, "grants": grants,
               "revisions": revisions, "state": {"version": d["mapping_epoch"], "acl_version": d["acl_epoch"]}, "lifecycle": lifecycle,
               "deployment": {"id": deployment, "denied": d["denied"], "authority_generation": d["authority_generation"],
                              "mapping_epoch": d["mapping_epoch"], "acl_epoch": d["acl_epoch"], "checkpoint_initialized": cp["initialized"]},
               "post_import_writes": {"decisions": decisions, "chain_sequence": chain,
                                      "scoped": scoped_writes, "unscoped": unscoped_writes}}
    reverse["section_hashes"] = {name: digest_of(reverse[name]) for name in REVERSIBLE}
    reverse["evidence_digest"] = digest_of({"deployment": reverse["deployment"], "post_import_writes": reverse["post_import_writes"]})
    reverse["digest"] = digest_of({"sections": reverse["section_hashes"], "evidence": reverse["evidence_digest"]})
    return reverse


def verify_reverse(reverse):
    _require(type(reverse) is dict and reverse.get("format") == REVERSE_FORMAT, "reverse format")
    sections = {name: digest_of(reverse[name]) for name in REVERSIBLE}
    evidence = digest_of({"deployment": reverse["deployment"], "post_import_writes": reverse["post_import_writes"]})
    _require(reverse.get("section_hashes") == sections and reverse.get("evidence_digest") == evidence, "reverse export hash mismatch")
    _require(reverse.get("digest") == digest_of({"sections": sections, "evidence": evidence}), "reverse export digest mismatch")
    return reverse["digest"]


def reversible_projection(export):
    """The part of a legacy export that a lossless reverse export must reproduce byte-for-byte (canonical JSON)."""
    verify_export(export)
    lifecycle = export["lifecycle"]
    projected = None
    if lifecycle is not None and lifecycle["generation"] > 0:
        projected = {"generation": lifecycle["generation"], "digest": lifecycle["digest"], "iat": lifecycle["iat"], "expiry": lifecycle["expiry"]}
    out = {name: export[name] for name in ("principals", "group_bindings", "compartments", "grants", "revisions")}
    out["state"] = {"version": export["state"]["version"], "acl_version": export["state"]["acl_version"]}
    out["lifecycle"] = projected
    out["section_hashes"] = {name: digest_of(out[name]) for name in REVERSIBLE}
    out["digest"] = digest_of(out["section_hashes"])
    return out


def round_trip(export, reverse):
    """Section-by-section hash comparison; lossless only when every reversible section hashes identically."""
    left = reversible_projection(export)
    verify_reverse(reverse)
    sections = {}
    for name in REVERSIBLE:
        original, back = left["section_hashes"][name], digest_of(reverse[name])
        sections[name] = {"original": original, "reverse": back, "equal": original == back}
    return {"lossless": all(s["equal"] for s in sections.values()), "sections": sections, "irreversible": dict(IRREVERSIBLE),
            "export_digest": export["digest"], "projection_digest": left["digest"], "reverse_digest": reverse["digest"]}


def rollback_decision(verdict, reverse, plan):
    """Matched restore only; any post-import write or divergence refuses rollback to the stale SQLite state."""
    _require(type(plan) is dict and plan.get("format") == PLAN_FORMAT and plan["export_digest"] == verdict["export_digest"], "plan/verdict binding")
    _require(verify_reverse(reverse) == verdict["reverse_digest"], "verdict/reverse binding")
    if not verdict["lossless"]:
        divergent = sorted(name for name, s in verdict["sections"].items() if not s["equal"])
        return {"decision": "refuse", "reason": "reverse export diverges from the original export; no lossless reverse path", "sections": divergent}
    writes = reverse["post_import_writes"]
    drift = {k: (plan["deployment"][k], reverse["deployment"][k]) for k in ("denied", "authority_generation", "mapping_epoch", "acl_epoch", "checkpoint_initialized")
             if plan["deployment"][k] != reverse["deployment"][k]}
    # Fail closed unless the coverage groups partition the deployment-scoped census exactly. This is the
    # property that stops the defect recurring when the schema grows: an unclassified table refuses here
    # rather than disappearing from the verdict, and a table in two groups refuses rather than being
    # reported twice. The census is written independently of the groups, so this check can actually fail.
    groups = (SCOPED_WRITE_TABLES, SIGNAL_SCOPED_TABLES, DRIFT_COVERED_SCOPED_TABLES,
              SECTION_HASH_SCOPED_TABLES, UNMEASURED_SCOPED_TABLES)
    classified = [t for group in groups for t in group]
    _require(len(classified) == len(set(classified)), "coverage groups overlap: a deployment-scoped table is classified twice")
    _require(len(SCOPED_TABLE_CENSUS) == len(set(SCOPED_TABLE_CENSUS)), "deployment-scoped census repeats a table")
    unclassified = sorted(set(SCOPED_TABLE_CENSUS) - set(classified))
    _require(not unclassified, "deployment-scoped tables in no coverage group: " + ", ".join(unclassified))
    _require(not sorted(set(classified) - set(SCOPED_TABLE_CENSUS)), "coverage group names a table outside the deployment-scoped census")
    # Seam check: the counters actually present must be the measured set, not whatever the reverse carried.
    _require(set(writes["scoped"]) == set(SCOPED_WRITE_TABLES), "reverse export did not count the measured scoped set")
    # The refusal baseline per scoped table, decided by name and never by a defaulted lookup.
    baselines = {}
    for table in writes["scoped"]:
        if table in IMPORT_WRITTEN_SCOPED_TABLES:
            _require(table in plan["counts"], "plan carries no planned baseline for an import-written table: " + table)
            baselines[table] = plan["counts"][table]
        else:
            baselines[table] = 0  # deliberate: the import never writes this table, so ANY row is post-import
    written = sorted(t for t, n in writes["scoped"].items() if n > baselines[t])
    if writes["decisions"] > 0:
        written.append("rb_access.decisions")
    if writes["chain_sequence"] > 0:
        written.append("rb_access.chain_heads")
    if written or drift:
        return {"decision": "refuse", "reason": "post-write PostgreSQL state cannot revert to stale SQLite; retain the matched restore point or roll forward",
                "post_import_writes": dict(writes), "deployment_drift": drift, "written_tables": sorted(written)}
    return {"decision": "matched-restore", "restore_point": verdict["export_digest"],
            "note": "only the retained SQLite file whose export digest equals restore_point may be restored; the PostgreSQL deployment is still denied",
            # A matched restore is a PARTIAL result and must not be consumable as a complete one. The two
            # flags are written out false rather than omitted, because an absent key reads as an oversight
            # while an explicit false reads as a statement. Nothing in this module verifies a recovery or
            # accepts a cutover, so nothing here may be quoted as having done either.
            "acceptance": {"recovery_verified": False, "cutover_acceptable": False, "complete": False,
                           "means": "the retained restore point still matches the reversible sections and no write "
                                    "this decision measures has occurred; it does NOT mean nothing was written, "
                                    "does NOT verify that a restore would succeed, and is NOT cutover acceptance",
                           "measured_of_scoped_tables": [len(SCOPED_WRITE_TABLES) + len(SIGNAL_SCOPED_TABLES)
                                                         + len(DRIFT_COVERED_SCOPED_TABLES), len(SCOPED_TABLE_CENSUS)]},
            # The complete partition, machine-readable. Every deployment-scoped table is in exactly one of
            # these three; the fail-closed check above is what guarantees it rather than this comment.
            "coverage": {"measured": {"counted": sorted(SCOPED_WRITE_TABLES + SIGNAL_SCOPED_TABLES),
                                      "deployment_drift": sorted(DRIFT_COVERED_SCOPED_TABLES)},
                         "covered_by_section_hash": sorted(SECTION_HASH_SCOPED_TABLES),
                         "unmeasured": sorted(UNMEASURED_SCOPED_TABLES),
                         "scoped_census": sorted(SCOPED_TABLE_CENSUS)},
            # Positive token: matched-restore is a bounded claim, and the boundary is stated rather than left
            # to be inferred from silence. These counts were observed and deliberately NOT decisive (Q7).
            "unattributed": {"reason": "Q7 PROVISIONAL: these tables carry no deployment column, so no row in them can be "
                                       "attributed to this deployment; the counts are disclosed, not decisive, and a shared "
                                       "estate may legitimately hold another deployment's content digests and jobs",
                             "tables": sorted(UNSCOPED_WRITE_TABLES), "counts": dict(writes["unscoped"])},
            # Second positive token. The boundary of a matched-restore claim is not only the shared unscoped
            # estate: these deployment-scoped tables are writable after import and this decision does not
            # look at them at all, so the verdict says so where the verdict is consumed.
            "unmeasured_scoped": {"reason": "deployment-scoped and post-import-writable, but neither counted by this "
                                            "decision nor reconstructed by any reversible export section: a row written "
                                            "in one of these after the import still yields matched-restore",
                                  "tables": sorted(UNMEASURED_SCOPED_TABLES)}}


# ---------------------------------------------------------------- equivalence checker

@dataclass(frozen=True)
class Assertion:
    """One frozen synthetic query: identity claims plus a bounded lexical request."""
    name: str
    subject: str
    groups: tuple
    query: str
    kinds: tuple = ("docs",)
    categories: tuple = None
    limit: int = 25
    require_order: bool = False

    def filter(self):
        """Normalised AND contract-validated filter, so both paths see the same vocabulary (service.py validate)."""
        f = {"version": 2, "kinds": list(self.kinds)}
        if self.categories is not None:
            f["categories"] = list(self.categories)
        f = filter_normalize(f)
        try:
            validate("filter", f)
        except ValidationError:
            raise MigrationRefused("assertion filter outside the v2 contract vocabulary: " + self.name) from None
        return f


def export_scope(export, subject, groups, *, now=None):
    """Model of Control.authority (control.py) evaluated over the export; None means denied.

    Carries every legacy denial: unbound/inactive principal, binding version, acl_fresh, lifecycle denied or
    expired (expiry + 10 s grace), and the lifecycle_enabled=0 branch where claim groups are grant subjects
    verbatim (which the importer refuses). With lifecycle_enabled=1 this equals the PostgreSQL ids CTE.
    """
    state = export["state"]
    principal = next((p for p in export["principals"] if p["subject"] == subject), None)
    if principal is None or not principal["active"] or principal["version"] != state["version"] or not state.get("acl_fresh"):
        return None
    if state.get("lifecycle_enabled"):
        live = export["lifecycle"]
        if live is None or live["denied"] or (time.time() if now is None else now) > live["expiry"] + 10:
            return None
        active_groups = {g["id"] for g in export["group_bindings"] if g["active"] and g["assertion_grp"] in set(groups)}
    else:
        active_groups = set(groups)
    active = {c["id"] for c in export["compartments"] if c["state"] == "active"}
    return sorted({g["compartment"] for g in export["grants"] if g["compartment"] in active and g["operation"] == "read"
                   and ((g["type"] == "user" and g["subject"] == principal["principal"]) or (g["type"] == "group" and g["subject"] in active_groups))})


# Exact SQL and predicate of Service._row (service.py); tests/test_migration_equality.py asserts both against its source.
RELEASE_FILTER_SQL = "SELECT r.compartment,r.hash,r.title,r.kind,r.category,c.label FROM revisions r JOIN compartments c ON c.id=r.compartment WHERE r.ref=? AND r.deleted=0 AND c.state='active'"
RELEASE_FILTER_PREDICATE = 'not r or r[0] not in scope or r[3] not in f["kinds"] or ("categories" in f and r[4] not in f["categories"])'


def _released(r, scope, f):
    return not (not r or r[0] not in scope or r[3] not in f["kinds"] or ("categories" in f and r[4] not in f["categories"]))


def legacy_reference_sets(control, driver, assertions, *, deadline_seconds=3.0):
    """Legacy path: Control.authority scope, FTSDriver refs, then the Service._row release filter (no CAS read)."""
    out = {}
    for a in assertions:
        f = a.filter()
        try:
            scope = control.authority({"sub": a.subject, "grp": list(a.groups)})
        except Denied:
            out[a.name] = {"denied": True, "scope": [], "refs": []}
            continue
        refs = driver.query(a.query, scope, f, a.limit, time.monotonic() + deadline_seconds) if scope else []
        kept = []
        with control.connect() as c:
            for ref in refs:
                if _released(c.execute(RELEASE_FILTER_SQL, (ref,)).fetchone(), scope, f):
                    kept.append(ref)
        out[a.name] = {"denied": False, "scope": sorted(scope), "refs": kept}
    return out


def postgres_reference_sets(connection_factory, deployment, pool, assertions, *, chain=None, deadline_seconds=3.0):
    """PostgreSQL path on the real seams: transaction bridge authority + LexicalDriver. Harness use only."""
    from .transaction_bridge import resolve_in_fresh_transaction
    from .lexical import LexicalDriver
    from .protocols import AuthorityDenied, VerifiedClaims
    driver = LexicalDriver(deployment.id, pool, chain=chain)
    out = {}
    for a in assertions:
        claims = VerifiedClaims(deployment.issuer, deployment.audience, a.subject, tuple(a.groups))
        with connection_factory() as connection:
            try:
                scope = resolve_in_fresh_transaction(connection, claims, deployment).compartment_ids
            except AuthorityDenied:
                out[a.name] = {"denied": True, "scope": [], "refs": []}
                continue
        refs = driver.query(a.query, set(scope), a.filter(), a.limit, time.monotonic() + deadline_seconds) if scope else []
        out[a.name] = {"denied": False, "scope": sorted(scope), "refs": list(refs)}
    return out


def compare_reference_sets(assertions, left, right):
    """Deterministic comparison: denial, scope and ref SETS must agree; order is reported, required only when asked."""
    differences = []
    order = {}
    for a in assertions:
        l, r = left.get(a.name), right.get(a.name)
        if l is None or r is None:
            differences.append({"assertion": a.name, "kind": "missing", "left": l is not None, "right": r is not None})
            continue
        if l["denied"] != r["denied"]:
            differences.append({"assertion": a.name, "kind": "denied", "left": l["denied"], "right": r["denied"]})
        if sorted(l["scope"]) != sorted(r["scope"]):
            differences.append({"assertion": a.name, "kind": "scope", "left_only": sorted(set(l["scope"]) - set(r["scope"])), "right_only": sorted(set(r["scope"]) - set(l["scope"]))})
        ls, rs = set(l["refs"]), set(r["refs"])
        if len(ls) != len(l["refs"]) or len(rs) != len(r["refs"]):
            differences.append({"assertion": a.name, "kind": "duplicate refs"})
        if ls != rs:
            differences.append({"assertion": a.name, "kind": "refs", "left_only": sorted(ls - rs), "right_only": sorted(rs - ls)})
        order[a.name] = list(l["refs"]) == list(r["refs"])
        if a.require_order and not order[a.name]:
            differences.append({"assertion": a.name, "kind": "order", "left": list(l["refs"]), "right": list(r["refs"])})
    extra = sorted((set(left) | set(right)) - {a.name for a in assertions})
    if extra:
        differences.append({"assertion": None, "kind": "unexpected results", "names": extra})
    return {"equal": not differences, "differences": differences, "order": order}
