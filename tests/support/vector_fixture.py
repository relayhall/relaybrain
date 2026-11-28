"""Synthetic vector-store fixtures for the live N2 tests and scripts/measure_vector_paths.py.

Everything is written as the superuser of a disposable database (tests/support/pg_live.py), in bulk with
COPY, through the real schema of migrations 1-13: deployment, provider configuration, generation,
Compartments, heads, CAS commitments, revisions, chunks, RBV1 vector artifacts and projections (the
projection trigger checks every row). No real data: refs, hashes and vectors are derived from a seed.

`raw_rows` is the OUTSIDE ANCHOR of the tests: it reads the tables directly (no driver code, no driver
SQL) so that the allowed set and the brute-force neighbours are computed in Python, independently of the
statements under test.
"""
import hashlib
import json
import math
import random
import struct
import uuid

from relaybrain.foundation.vector_codec import vector_checksum


def h(*parts):
    return hashlib.sha256("/".join(map(str, parts)).encode("utf-8")).hexdigest()


def f32(values):
    return list(struct.unpack("<%df" % len(values), struct.pack("<%df" % len(values), *values)))


def text(vector):
    return "[" + ",".join(repr(x) for x in vector) + "]"


def cosine(a, b):
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return 1.0 - dot / (na * nb)


def unit(rnd, dims):
    v = [rnd.gauss(0, 1) for _ in range(dims)]
    n = math.sqrt(sum(x * x for x in v))
    return [x / n for x in v]


def near(rnd, center, spread):
    return f32([c + rnd.gauss(0, spread) for c in center])


class Store:
    """One deployment with one provider configuration; generations, Compartments and documents on demand."""

    def __init__(self, connection, seed, *, deployment=None):
        self.c = connection
        self.rnd = random.Random(seed)
        self.seed = seed
        self.deployment = deployment or str(uuid.UUID(int=self.rnd.getrandbits(128)))
        self.config = h("config", seed)
        self.fingerprints = {}
        self.docs = {}       # ref -> dict(compartment, kind, category, tombstoned, version)
        self._revisions = set()
        with self.c.transaction():
            # A deployment row as bootstrap leaves it (denied, generation 0, an uninitialized checkpoint): the
            # vector driver never reads deployments; its authorization is the scope, heads and Compartments.
            self.c.execute("INSERT INTO rb_authority.deployments(id,issuer,audience,authority_generation,mapping_epoch,acl_epoch,"
                           "authority_expires_at,denied) VALUES(%s,'synthetic-issuer','synthetic-audience',0,0,0,"
                           "clock_timestamp()+interval '1 day',true)", (self.deployment,))
            self.c.execute("INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)", (self.deployment,))
            self.c.execute("INSERT INTO rb_provider.configs(deployment_id,config_digest,fingerprint,schema_version,secret_ref,"
                           "egress_policy,activation,config) VALUES(%s,%s,%s,1,'secret-ref:fixture/n2','disabled','fixture',%s::jsonb)",
                           (self.deployment, self.config, h("config-fingerprint", seed),
                            json.dumps({"secret_ref": "secret-ref:fixture/n2"})))

    def generation(self, dims, metric="cosine"):
        gid = str(uuid.UUID(int=self.rnd.getrandbits(128)))
        fingerprint = h("fingerprint", self.seed, gid)
        with self.c.transaction():
            self.c.execute("INSERT INTO rb_model.processing_generations(deployment_id,id,parser_spec,chunker_spec,provider_config_id,"
                           "embedding_fingerprint,dimensions,metric) VALUES(%s,%s,'synthetic-parser/1','synthetic-chunker/1',%s,%s,%s,%s)",
                           (self.deployment, gid, self.config, fingerprint, dims, metric))
        self.fingerprints[gid] = fingerprint
        return gid

    def activate(self, gid):
        with self.c.transaction():
            for edge in ("validating", "ready", "active"):
                self.c.execute("UPDATE rb_model.processing_generations SET status=%s WHERE deployment_id=%s AND id=%s",
                               (edge, self.deployment, gid))
            self.c.execute("INSERT INTO rb_model.generation_heads(deployment_id,generation_id,publication_epoch) VALUES(%s,%s,1)",
                           (self.deployment, gid))

    def ensure_index(self, gid):
        with self.c.transaction():
            return self.c.execute("SELECT rb_model.ensure_projection_index(%s,%s)", (self.deployment, gid)).fetchone()[0]

    def compartment(self, state="active"):
        return self.compartments(1, state)[0]

    def compartments(self, n, state="active"):
        ids = [str(uuid.UUID(int=self.rnd.getrandbits(128))) for _ in range(n)]
        with self.c.transaction():
            with self.c.cursor().copy("COPY rb_authority.compartments(id,deployment_id,kind,stable_id,label,state) FROM STDIN") as copy:
                for cid in ids:
                    copy.write_row((cid, self.deployment, "project", "c-" + cid, "synthetic", state))
        return ids

    def load(self, gid, docs):
        """docs: [(ref, compartment, [vector, ...], options)]; options may set kind, category, tombstoned,
        version (the head's current version, default 1) and projected_version (the revision whose chunks are
        projected, default the current one)."""
        fingerprint = self.fingerprints[gid]
        objects, heads, revisions, chunks, artifacts, projections = {}, [], [], [], [], []
        for ref, compartment, vectors, options in docs:
            kind = options.get("kind", "docs")
            category = options.get("category", "topic:general")
            tombstoned = options.get("tombstoned", False)
            version = options.get("version", 1)
            projected = options.get("projected_version", version)
            content = {v: h("content", self.seed, ref, v) for v in range(1, version + 1)}
            for v in sorted({projected, version}):
                objects[content[v]] = 1024
            if ref not in self.docs:
                heads.append((self.deployment, ref, compartment, content[version], 1024, "synthetic", kind, category, version, tombstoned))
                self.docs[ref] = {"compartment": compartment, "kind": kind, "category": category,
                                  "tombstoned": tombstoned, "version": version, "content": content[version]}
            revision_ids = {}
            for v in sorted({projected, version}):
                rid = str(uuid.UUID(hex=h("revision", self.seed, ref, v)[:32]))
                revision_ids[v] = rid
                revisions.append((self.deployment, rid, ref, v, content[v]))
            rid = revision_ids[projected]
            for ordinal, vector in enumerate(vectors):
                vector = f32(vector)
                content_hash = h("chunk", self.seed, gid, ref, projected, ordinal)
                blob = vector_checksum(vector)
                objects[blob] = 8 + 4 * len(vector)
                chunks.append((self.deployment, rid, gid, ordinal, content_hash,
                               json.dumps({"end": 100 * (ordinal + 1), "start": 100 * ordinal}), h("context", content_hash)))
                artifacts.append((self.deployment, fingerprint, content_hash, blob, len(vector)))
                projections.append((self.deployment, gid, rid, ordinal, fingerprint, content_hash, text(vector)))
        with self.c.transaction():
            cur = self.c.cursor()
            known = {r[0] for r in cur.execute("SELECT digest FROM rb_content.objects WHERE digest=ANY(%s)", (list(objects),)).fetchall()}
            for sql, rows in (
                    ("COPY rb_content.objects(digest,byte_length) FROM STDIN", [(d, n) for d, n in objects.items() if d not in known]),
                    ("COPY rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,"
                     "publication_version,tombstoned) FROM STDIN", heads),
                    ("COPY rb_content.revisions(deployment_id,id,ref,publication_version,content_sha256) FROM STDIN",
                     sorted(set(revisions) - self._revisions)),
                    ("COPY rb_model.chunks(deployment_id,revision_id,generation_id,ordinal,content_hash,offsets,context_hash) FROM STDIN", chunks),
                    ("COPY rb_model.vector_artifacts(deployment_id,embedding_fingerprint,input_hash,vector_blob_hash,dimensions) FROM STDIN",
                     artifacts),
                    ("COPY rb_model.projections(deployment_id,generation_id,revision_id,ordinal,embedding_fingerprint,input_hash,embedding)"
                     " FROM STDIN", projections)):
                with cur.copy(sql) as copy:
                    for row in rows:
                        copy.write_row(row)
        self._revisions |= set(revisions)
        return len(projections)

    def analyze(self):
        with self.c.transaction():
            for table in ("rb_model.projections", "rb_publication.heads", "rb_content.revisions", "rb_authority.compartments"):
                self.c.execute("ANALYZE " + table)


def chain_of(deployment):
    """The synthetic access chain of a deployment (one per deployment, derived from its id)."""
    return str(uuid.UUID(hex=h("chain", deployment)[:32]))


def bind_native(connection, deployment, login="relaybrain_native"):
    """Bind `login` to `deployment` and its chain in rb_access.native_logins, as bind-logins.sql binds the native login
    (the chain head is created once per deployment). A login has one binding: binding it again moves it. Returns the
    chain the bound vector search (rb_model.search_projections, 0016) must be called with."""
    chain = chain_of(deployment)
    with connection.transaction():
        connection.execute(
            "INSERT INTO rb_access.chain_heads(deployment_id,chain_id,sequence,digest,segment_manifest_sha256)"
            " SELECT %s::uuid,%s::uuid,0,sha256(convert_to('RBACCESS3-GENESIS','UTF8')||'\\x00'::bytea"
            "||uuid_send(%s::uuid)||uuid_send(%s::uuid)||m),m FROM (SELECT sha256('synthetic-manifest'::bytea) m) x"
            " ON CONFLICT DO NOTHING", (deployment, chain, deployment, chain))
        connection.execute("INSERT INTO rb_access.native_logins(login_name,deployment_id,chain_id) VALUES(%s,%s,%s)"
                           " ON CONFLICT (login_name) DO UPDATE SET deployment_id=EXCLUDED.deployment_id, chain_id=EXCLUDED.chain_id",
                           (login, deployment, chain))
    return chain


def raw_rows(connection, deployment, generation):
    """OUTSIDE ANCHOR: the tables read directly, as plain rows, for Python-side authorization and brute force."""
    with connection.transaction():
        heads = {r[0]: {"compartment": str(r[1]), "content": r[2], "kind": r[3], "category": r[4], "version": r[5], "tombstoned": r[6]}
                 for r in connection.execute("SELECT ref,compartment_id,content_sha256,kind,category,publication_version,tombstoned"
                                             " FROM rb_publication.heads WHERE deployment_id=%s", (deployment,)).fetchall()}
        states = {str(r[0]): (str(r[1]), r[2]) for r in connection.execute(
            "SELECT id,deployment_id,state FROM rb_authority.compartments").fetchall()}
        revisions = {str(r[0]): (r[1], r[2], r[3]) for r in connection.execute(
            "SELECT id,ref,publication_version,content_sha256 FROM rb_content.revisions WHERE deployment_id=%s", (deployment,)).fetchall()}
        vectors = [(str(r[0]), json.loads(r[1])) for r in connection.execute(
            "SELECT revision_id,embedding::text FROM rb_model.projections WHERE deployment_id=%s AND generation_id=%s",
            (deployment, generation)).fetchall()]
    return {"deployment": deployment, "heads": heads, "states": states, "revisions": revisions, "vectors": vectors}


def allowed_vectors(raw, scope, kinds, categories=None):
    """Python's own reading of the authorization rule: (ref, vector) of every admitted projection row."""
    scope = set(scope)
    out = []
    for revision_id, vector in raw["vectors"]:
        ref, version, content = raw["revisions"][revision_id]
        head = raw["heads"].get(ref)
        if head is None or head["version"] != version or head["content"] != content or head["tombstoned"]:
            continue
        owner, state = raw["states"].get(head["compartment"], (None, None))
        if head["compartment"] not in scope or owner != raw["deployment"] or state != "active":
            continue
        if head["kind"] not in kinds or (categories is not None and head["category"] not in categories):
            continue
        out.append((ref, vector))
    return out


def brute_force(allowed, query, k):
    """Exact top-k refs by the minimum cosine distance over each ref's admitted chunks: [(distance, ref)]."""
    best = {}
    for ref, vector in allowed:
        d = cosine(vector, query)
        if ref not in best or d < best[ref]:
            best[ref] = d
    return sorted((d, r) for r, d in best.items())[:k], best


def recall(found, truth, best, tolerance=1e-6):
    """Fraction of the true top-k found; a returned ref whose true distance ties the k-th counts as found."""
    if not truth:
        return 1.0
    kth = truth[-1][0]
    hits = sum(1 for ref in found if ref in best and best[ref] <= kth + tolerance)
    return min(1.0, hits / len(truth))
