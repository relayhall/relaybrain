"""Synthetic multi-revision corpus for the N2b live tests (tombstone/ACL inheritance and the erasure drill).

Everything is written as the superuser of a disposable database (tests/support/pg_live.py) through the real schema
of migrations 1-13: a deployment, a provider configuration, generations, Compartments, and documents whose every
publication writes a head version, a CAS file with the real bytes, a content commitment, a revision row, a lexical
row (to_tsvector of the text) and, per generation, chunks, RBV1 artifacts (with their CAS blob files) and
projections. No real data: every text, ref and vector is synthetic.

The OUTSIDE ANCHOR helpers read the store without any driver code or driver SQL: `raw_state` (the rows of one
reference in every table), `page_hits` (pageinspect over every page of every relation of the store schemas and
their TOAST tables and indexes), `statistics_page_hits` (the same over pg_statistic and pg_statistic_ext_data, the
catalogs that hold sampled column values), `live_statistics_hits` (the planner statistics as pg_stats shows them),
`logical_dump` (COPY of every table of the store schemas, what a data dump writes), `cas_hits` (the CAS
directory's files) and `wal_hits` (pg_walinspect block data between two LSNs).
"""
import hashlib
import json
import random
import re
import struct
import uuid
from pathlib import Path

from relaybrain.foundation.vector_codec import vector_bytes, vector_checksum
from relaybrain.foundation.postgres.cas_files import cas_path

STORE_SCHEMAS = ('rb_authority', 'rb_publication', 'rb_access', 'rb_lexical', 'rb_content', 'rb_jobs', 'rb_provider',
                 'rb_model', 'rb_migrations', 'rb_erasure', 'rb_documents')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def h(*parts):
    return hashlib.sha256("/".join(map(str, parts)).encode("utf-8")).hexdigest()


def f32(values):
    return list(struct.unpack("<%df" % len(values), struct.pack("<%df" % len(values), *values)))


def vtext(vector):
    return "[" + ",".join(repr(x) for x in vector) + "]"


def le_pattern(values):
    """The little-endian float32 bytes of consecutive vector components: how pgvector stores them on a page."""
    return struct.pack("<%df" % len(values), *values)


def be_pattern(values):
    """The big-endian float32 bytes of consecutive vector components: how an RBV1 artifact stores them in the CAS."""
    return struct.pack(">%df" % len(values), *values)


class Corpus:
    def __init__(self, connection, cas_dir, seed, *, deployment=None):
        self.c = connection
        self.cas = Path(cas_dir)
        self.rnd = random.Random(seed)
        self.seed = seed
        self.deployment = deployment or str(uuid.UUID(int=self.rnd.getrandbits(128)))
        self.config = h("config", seed)
        self.generations = {}   # id -> (fingerprint, dims)
        self.heads = {}         # ref -> dict(version, compartment, content, kind, category, tombstoned)
        with self.c.transaction():
            self.c.execute("INSERT INTO rb_authority.deployments(id,issuer,audience,authority_generation,mapping_epoch,acl_epoch,"
                           "authority_expires_at,denied) VALUES(%s,'synthetic-issuer','synthetic-audience',0,0,0,"
                           "clock_timestamp()+interval '1 day',true)", (self.deployment,))
            self.c.execute("INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)", (self.deployment,))
            self.c.execute("INSERT INTO rb_provider.configs(deployment_id,config_digest,fingerprint,schema_version,secret_ref,"
                           "egress_policy,activation,config) VALUES(%s,%s,%s,1,'secret-ref:fixture/n2b','disabled','fixture',%s::jsonb)",
                           (self.deployment, self.config, h("config-fingerprint", seed),
                            json.dumps({"secret_ref": "secret-ref:fixture/n2b"})))

    # ---- structure ------------------------------------------------------------------------------------------------

    def generation(self, dims, metric="cosine", *, active=False):
        gid = str(uuid.UUID(int=self.rnd.getrandbits(128)))
        fingerprint = h("fingerprint", self.seed, gid)
        with self.c.transaction():
            self.c.execute("INSERT INTO rb_model.processing_generations(deployment_id,id,parser_spec,chunker_spec,provider_config_id,"
                           "embedding_fingerprint,dimensions,metric) VALUES(%s,%s,'synthetic-parser/1','synthetic-chunker/1',%s,%s,%s,%s)",
                           (self.deployment, gid, self.config, fingerprint, dims, metric))
            if active:
                for edge in ("validating", "ready", "active"):
                    self.c.execute("UPDATE rb_model.processing_generations SET status=%s WHERE deployment_id=%s AND id=%s",
                                   (edge, self.deployment, gid))
                self.c.execute("INSERT INTO rb_model.generation_heads(deployment_id,generation_id,publication_epoch) VALUES(%s,%s,1)",
                               (self.deployment, gid))
            if active:
                self.c.execute("SELECT rb_model.ensure_projection_index(%s,%s)", (self.deployment, gid))
        self.generations[gid] = (fingerprint, dims)
        return gid

    def compartment(self, state="active"):
        cid = str(uuid.UUID(int=self.rnd.getrandbits(128)))
        with self.c.transaction():
            self.c.execute("INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state) VALUES(%s,%s,'project',%s,'synthetic',%s)",
                           (cid, self.deployment, "c-" + cid, state))
        return cid

    def set_state(self, compartment, state):
        with self.c.transaction():
            self.c.execute("UPDATE rb_authority.compartments SET state=%s WHERE id=%s", (state, compartment))

    # ---- documents ------------------------------------------------------------------------------------------------

    def _cas_put(self, data):
        digest = sha(data)
        path = cas_path(self.cas, digest)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not path.exists():
            path.write_bytes(data)
        return digest

    def publish(self, ref, compartment, text, *, vectors=None, kind="docs", category="topic:general", title="synthetic",
                tombstoned=False, lexical=True):
        """One publication of `ref`: a new head version (or the first), its revision, CAS bytes, lexical row and,
        per generation in `vectors` ({generation: [vector, ...]}), chunks, artifacts and projections."""
        data = text.encode("utf-8")
        digest = self._cas_put(data)
        vectors = vectors or {}
        old = self.heads.get(ref)
        version = 1 if old is None else old["version"] + 1
        with self.c.transaction():
            self.c.execute("INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES(%s,%s,'text/plain') ON CONFLICT DO NOTHING",
                           (digest, len(data)))
            if old is None:
                self.c.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,"
                               "category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,1,%s)",
                               (self.deployment, ref, compartment, digest, len(data), title, kind, category, tombstoned))
            else:
                self.c.execute("UPDATE rb_publication.heads SET compartment_id=%s,content_sha256=%s,byte_length=%s,title=%s,kind=%s,"
                               "category=%s,publication_version=publication_version+1,tombstoned=%s WHERE deployment_id=%s AND ref=%s",
                               (compartment, digest, len(data), title, kind, category, tombstoned, self.deployment, ref))
            revision = str(uuid.UUID(hex=h("revision", self.seed, self.deployment, ref, version)[:32]))
            self.c.execute("INSERT INTO rb_content.revisions(deployment_id,id,ref,publication_version,content_sha256) VALUES(%s,%s,%s,%s,%s)",
                           (self.deployment, revision, ref, version, digest))
            if lexical:
                self.c.execute("INSERT INTO rb_lexical.entries(deployment_id,ref,publication_version,content_sha256,search_config,"
                               "projection_version,lexemes) VALUES(%s,%s,%s,%s,'simple',1,to_tsvector('simple'::regconfig,%s))",
                               (self.deployment, ref, version, digest, text))
            for gid, chunk_vectors in vectors.items():
                fingerprint, dims = self.generations[gid]
                for ordinal, vector in enumerate(chunk_vectors):
                    vector = f32(vector)
                    assert len(vector) == dims
                    # The chunk's text identity: a shared vector (same chunk text) shares its content hash.
                    content_hash = h("chunk", vtext(vector))
                    blob = vector_bytes(vector)
                    blob_digest = self._cas_put(blob)
                    assert blob_digest == vector_checksum(vector)
                    self.c.execute("INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES(%s,%s,'application/x-rbv1') ON CONFLICT DO NOTHING",
                                   (blob_digest, len(blob)))
                    start = min(ordinal, len(data) - 1) if data else 0
                    self.c.execute("INSERT INTO rb_model.chunks(deployment_id,revision_id,generation_id,ordinal,content_hash,offsets,context_hash)"
                                   " VALUES(%s,%s,%s,%s,%s,%s::jsonb,%s)",
                                   (self.deployment, revision, gid, ordinal, content_hash,
                                    json.dumps({"end": start + 1, "start": start}), h("context", content_hash)))
                    self.c.execute("INSERT INTO rb_model.vector_artifacts(deployment_id,embedding_fingerprint,input_hash,vector_blob_hash,dimensions)"
                                   " VALUES(%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING", (self.deployment, fingerprint, content_hash, blob_digest, dims))
                    self.c.execute("INSERT INTO rb_model.projections(deployment_id,generation_id,revision_id,ordinal,embedding_fingerprint,input_hash,"
                                   "embedding) VALUES(%s,%s,%s,%s,%s,%s,%s::public.vector)",
                                   (self.deployment, gid, revision, ordinal, fingerprint, content_hash, vtext(vector)))
        self.heads[ref] = {"version": version, "compartment": compartment, "content": digest, "kind": kind,
                           "category": category, "tombstoned": tombstoned, "title": title, "text": text}
        return version

    def tombstone(self, ref):
        """A versioned tombstone: same content and Compartment, tombstoned at the next version (its revision is written
        too, as revisions.record does for a tombstoned head)."""
        head = self.heads[ref]
        return self.publish(ref, head["compartment"], head["text"], kind=head["kind"], category=head["category"],
                            title=head["title"], tombstoned=True, lexical=False)

    def analyze(self):
        with self.c.transaction():
            for table in ("rb_model.projections", "rb_publication.heads", "rb_content.revisions", "rb_authority.compartments",
                          "rb_lexical.entries"):
                self.c.execute("ANALYZE " + table)


# ---- outside anchors ----------------------------------------------------------------------------------------------

def raw_state(connection, deployment, ref):
    """Every row the store holds for one reference, read directly (counts per table, and the revision ids)."""
    with connection.transaction():
        revisions = [str(r[0]) for r in connection.execute(
            "SELECT id FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s", (deployment, ref)).fetchall()]
        head = connection.execute("SELECT publication_version,tombstoned,title,content_sha256,compartment_id FROM rb_publication.heads"
                                  " WHERE deployment_id=%s AND ref=%s", (deployment, ref)).fetchone()
        out = {
            "head": None if head is None else {"version": head[0], "tombstoned": head[1], "title": head[2], "content": head[3],
                                               "compartment": str(head[4])},
            "revisions": revisions,
            "lexical": connection.execute("SELECT count(*) FROM rb_lexical.entries WHERE deployment_id=%s AND ref=%s",
                                          (deployment, ref)).fetchone()[0],
        }
        for name, table in (("chunks", "rb_model.chunks"), ("projections", "rb_model.projections")):
            out[name] = connection.execute("SELECT count(*) FROM " + table + " WHERE deployment_id=%s AND revision_id=ANY(%s::uuid[])",
                                           (deployment, revisions)).fetchone()[0]
    return out


def relations(connection, schemas=STORE_SCHEMAS):
    """Every relation with storage in the store schemas (or `schemas`), with their TOAST tables and TOAST indexes."""
    schemas = list(schemas)
    rows = connection.execute(
        "SELECT c.oid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace"
        " WHERE n.nspname=ANY(%s) AND c.relkind IN ('r','i','t','m')"
        " UNION SELECT t.oid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_class t ON t.oid=c.reltoastrelid"
        " WHERE n.nspname=ANY(%s)"
        " UNION SELECT i.indexrelid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace"
        " JOIN pg_index i ON i.indrelid=c.reltoastrelid WHERE n.nspname=ANY(%s) ORDER BY 1",
        (schemas, schemas, schemas)).fetchall()
    return [r[0] for r in rows]


STATISTICS_CATALOGS = ('pg_catalog.pg_statistic', 'pg_catalog.pg_statistic_ext_data')


def statistics_relations(connection):
    """pg_statistic and pg_statistic_ext_data with their TOAST tables and every index of both."""
    rows = connection.execute(
        "SELECT c.oid::regclass::text FROM pg_class c WHERE c.oid=ANY(%s::regclass[])"
        " UNION SELECT c.reltoastrelid::regclass::text FROM pg_class c WHERE c.oid=ANY(%s::regclass[]) AND c.reltoastrelid<>0"
        " UNION SELECT i.indexrelid::regclass::text FROM pg_index i WHERE i.indrelid=ANY(%s::regclass[])"
        " UNION SELECT i.indexrelid::regclass::text FROM pg_index i JOIN pg_class c ON c.reltoastrelid=i.indrelid"
        " WHERE c.oid=ANY(%s::regclass[]) ORDER BY 1", (list(STATISTICS_CATALOGS),) * 4).fetchall()
    return [r[0] for r in rows]


def statistics_page_hits(connection, patterns):
    """OUTSIDE ANCHOR (superuser, pageinspect) over the statistics catalogs: live and superseded rows alike."""
    return page_hits(connection, patterns, statistics_relations(connection))


def live_statistics_hits(connection, words):
    """The planner statistics as they are served (pg_stats, pg_stats_ext): {word: [schema.table.column holding it]}."""
    hits = {}
    for name, word in words.items():
        rows = connection.execute(
            "SELECT schemaname||'.'||tablename||'.'||attname FROM pg_stats WHERE schemaname=ANY(%s)"
            " AND position(%s in concat_ws(' ',most_common_vals::text,histogram_bounds::text,most_common_elems::text))>0"
            " UNION ALL SELECT schemaname||'.'||tablename||'.'||statistics_name FROM pg_stats_ext WHERE schemaname=ANY(%s)"
            " AND position(%s in coalesce(most_common_vals::text,''))>0 ORDER BY 1",
            (list(STORE_SCHEMAS), word, list(STORE_SCHEMAS), word)).fetchall()
        hits[name] = [r[0] for r in rows]
    return hits


def page_hits(connection, patterns, rels=None):
    """OUTSIDE ANCHOR (superuser, pageinspect): {pattern name: [relations whose raw pages contain those bytes]}.
    Reads every block of every store relation (or of `rels`) as bytes, live or dead, whatever SQL visibility says."""
    connection.execute("CHECKPOINT")
    hits = {name: [] for name in patterns}
    for rel in (relations(connection) if rels is None else rels):
        for name, pattern in patterns.items():
            found = connection.execute(
                "SELECT EXISTS(SELECT 1 FROM generate_series(0, (pg_relation_size(%s::regclass)/current_setting('block_size')::int)::int-1) b"
                " WHERE position(%s::bytea in get_raw_page(%s, b)) > 0)", (rel, pattern, rel)).fetchone()[0]
            if found:
                hits[name].append(rel)
    return hits


def logical_dump(connection, schemas=STORE_SCHEMAS):
    """OUTSIDE ANCHOR: every row of every table of the store schemas (or `schemas`) as COPY text, what a data dump writes."""
    out = bytearray()
    tables = connection.execute(
        "SELECT c.oid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace"
        " WHERE n.nspname=ANY(%s) AND c.relkind='r' ORDER BY 1", (list(schemas),)).fetchall()
    with connection.cursor() as cursor:
        for (table,) in tables:
            out += ("-- " + table + "\n").encode()
            with cursor.copy("COPY " + table + " TO STDOUT") as copy:
                for block in copy:
                    out += bytes(block)
    return bytes(out)


def cas_hits(cas_dir, patterns):
    hits = {name: [] for name in patterns}
    for path in sorted(p for p in Path(cas_dir).rglob("*") if p.is_file()):
        data = path.read_bytes()
        for name, pattern in patterns.items():
            if pattern in data:
                hits[name].append(path.name)
    return hits


def wal_hits(connection, start_lsn, end_lsn, patterns):
    """OUTSIDE ANCHOR (superuser, pg_walinspect): {pattern name: number of WAL block records, between the two LSNs,
    whose block data or full-page image contains those bytes}."""
    hits = {}
    for name, pattern in patterns.items():
        hits[name] = connection.execute(
            "SELECT count(*) FROM pg_get_wal_block_info(%s::pg_lsn, %s::pg_lsn)"
            " WHERE position(%s::bytea in coalesce(block_data,''::bytea))>0 OR position(%s::bytea in coalesce(block_fpi_data,''::bytea))>0",
            (start_lsn, end_lsn, pattern, pattern)).fetchone()[0]
    return hits


def proposal_residuals(sql_text):
    """The residual sentences close() writes into every receipt, read from the proposal's SQL text (docs/erasure.md
    section 4 quotes each one verbatim)."""
    start = sql_text.index("'residuals', jsonb_build_array(") + len("'residuals', jsonb_build_array(")
    end = sql_text.index("));", start)
    return [s.replace("''", "'") for s in re.findall(r"'((?:[^']|'')*)'", sql_text[start:end])]
