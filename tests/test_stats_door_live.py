"""KV-V2 live PostgreSQL 16 tests: real rb_documents.documents digestion counts + POST /knowledge/stats [35c67cdf]."""
import hashlib
import json
import secrets
import shutil
import tempfile
import time
import unittest
import uuid
from pathlib import Path

import jwt
from starlette.testclient import TestClient

from relaybrain import governor, governor_native, http
from relaybrain.drivers.fabric import CATEGORIES, KnowledgeFabricDriver
from support import governor_fixture as gf
from support import pg_live
from test_dd2_governor_documents import _make_pdf, fixture_digester
from test_governor_native_live import GOVERNOR, READER, X, GovernorDatabase
from test_stats_door import (
    GROUP_DIR,
    GX,
    GX_NAME,
    GY,
    GY_DIR,
    GY_NAME,
    HUBS,
    MAP,
    MEMBER,
    OWNER,
    PX,
    PY,
    StatsBroker,
    fm,
    moc_fm,
)

DSN = pg_live.dsn()
INGEST = "relaybrain_ingest"


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class StatsDoorLiveTests(gf.GovernorWorld, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        cls.psycopg = psycopg
        cls.store_dir = tempfile.mkdtemp(prefix="rb-stats-live-")
        cls.cas_root = Path(cls.store_dir) / "cas"
        cls.cas_root.mkdir(mode=0o700)
        cls.db = GovernorDatabase("rb_stats_")
        cls.handles = []
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.handles.append(cls.su)
            cls.dep = str(uuid.uuid4())
            with cls.su.transaction():
                cls.su.execute(
                    "INSERT INTO rb_authority.deployments(id,issuer,audience,authority_generation,mapping_epoch,"
                    "acl_epoch,authority_expires_at,denied) VALUES(%s,'synthetic-issuer','synthetic-audience',0,0,0,"
                    "clock_timestamp()+interval '1 day',true)",
                    (cls.dep,),
                )
                cls.su.execute("INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)", (cls.dep,))
            cls.store_cids = {}
            for kind, stable in (
                [("personal", a) for a in (gf.A, gf.B, gf.C)]
                + [("project", p) for p in (gf.P, gf.Q, gf.R, gf.S, gf.G, X, PY)]
                + [("group", GX), ("group", GY)]
            ):
                cid = str(uuid.uuid4())
                cls.su.execute(
                    "INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)"
                    " VALUES(%s,%s,%s,%s,%s,'active')",
                    (cid, cls.dep, kind, stable, "store " + stable[-4:]),
                )
                cls.store_cids[(kind, stable)] = cid
            for stable_name in (governor_native.SHARED_STABLE_ID, governor_native.PUBLIC_STABLE_ID):
                row = cls.su.execute(
                    "SELECT id FROM rb_authority.compartments WHERE deployment_id=%s AND kind='base' AND stable_id=%s",
                    (cls.dep, stable_name),
                ).fetchone()
                cls.store_cids[("base", stable_name)] = str(row[0])

            cls.files = {}
            for role in (GOVERNOR, READER, INGEST):
                cls.db.passwords[role] = secrets.token_hex(16)
                cls.db._password(cls.psycopg.sql, role)
                p = Path(cls.store_dir) / (role + ".conninfo")
                p.write_text(cls.db.login_conninfo(role))
                p.chmod(0o600)
                cls.files[role] = str(p)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for h in getattr(cls, "handles", ()):
            try:
                h.close()
            except Exception:
                pass
        if hasattr(cls, "db"):
            cls.db.drop()
        if hasattr(cls, "store_dir"):
            shutil.rmtree(cls.store_dir, ignore_errors=True)

    def projects(self):
        g = lambda subject, op: {"subject_type": "user", "subject_id": subject, "operation": op, "consent_ref": "test"}
        return super().projects() + [
            {"id": X, "label": "Project X", "active": True, "grants": [g(gf.A, "read"), g(gf.C, "read")]},
            {"id": PY, "label": "Project PY", "active": True, "grants": [g(gf.C, "read")]},
        ]

    def setUp(self):
        super().setUp()
        for tbl in ("rb_documents.documents", "rb_publication.heads", "rb_content.revisions",
                    "rb_content.objects", "rb_erasure.requests", "rb_jobs.outbox",
                    "rb_governor.document_proposals"):
            self.su.execute(f"ALTER TABLE {tbl} DISABLE TRIGGER USER")
            self.su.execute(f"DELETE FROM {tbl}")
            self.su.execute(f"ALTER TABLE {tbl} ENABLE TRIGGER USER")

        self.gx = "88888888-9999-4aaa-8bbb-cccccccccccc"
        self.gy = "99999999-aaaa-4bbb-8ccc-dddddddddddd"
        with self.c.connect() as conn:
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')",
                         (self.gx, gf.ISSUER, "group", GX, GX_NAME))
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')",
                         (self.gy, gf.ISSUER, "group", GY, GY_NAME))
            conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-member')", (self.gx, gf.A))
            conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-member')", (self.gy, gf.C))

        self.broker = StatsBroker()
        self.broker.add("knowledge/shared/s1.md", fm("S1") + "[[gx-1]]\n")
        self.broker.add("knowledge/public/pub1.md", fm("Pub1") + "pub\n")
        self.broker.add(GROUP_DIR + "gx-1.md", fm("GX1") + "[[s1]]\n")
        self.broker.add(GY_DIR + "gy-hidden.md", fm("GY Hidden") + "[[s1]]\n")
        self.broker.add("knowledge/projects/py/py-hidden.md", fm("PY Hidden", "relayhall_project: " + PY + "\n") + "[[s1]]\n")
        self.driver = KnowledgeFabricDriver.from_config(self.c, gf.ISSUER, {
            "broker_url": "http://broker.invalid:8940",
            "credential_file": "/nonexistent/kf-credential",
            "identity_map": [{"account": gf.A, "actor": "a", "path_prefix": "knowledge/users/a/"}],
            "notes": True,
        }, transport=self.broker)
        fixed_now = float(int(time.time()))
        self.driver.index_keeper._clock = lambda: fixed_now
        self.assertTrue(self.driver.index_keeper.refresh_once())
        from relaybrain.service import Service
        self.s = Service(self.g, self.cas_root.parent / "relay_cas", [self.driver], ["relaybrain:note", *CATEGORIES])

        native_cfg = {
            "write_conninfo_file": self.files[GOVERNOR],
            "read_conninfo_file": self.files[READER],
            "deployment_id": self.dep,
            "cas_root": str(self.cas_root),
            "private_markers": ["zz-private-marker-zz"],
            "daily_commits_total": 400,
        }
        self.gov = governor.Governor(self.c, self.g, self.s, None, {"target": "native", "native": native_cfg})
        self.gov.digester = fixture_digester
        self.client = TestClient(http.application(self.s, self.gov))
        self.client.__enter__()

    def tearDown(self):
        if hasattr(self, "client"):
            self.client.__exit__(None, None, None)
        if hasattr(self, "driver"):
            self.driver.close()
        super().tearDown()

    def _insert_doc(self, kind, stable_id, owner_account, digestion_state, *,
                    review_paused=False, released_sha=None, tombstoned=False, erased=False, erasure_open=False):
        ref = "doc/" + secrets.token_hex(16)
        payload = b"doc-payload-" + ref.encode("ascii")
        sha = hashlib.sha256(payload).hexdigest()
        store_cid = self.store_cids[(kind, stable_id)]
        q_sha = sha if digestion_state == "quarantined" else None
        q_len = len(payload) if digestion_state == "quarantined" else None
        for tbl in ("rb_content.objects", "rb_content.revisions", "rb_publication.heads",
                    "rb_documents.documents", "rb_erasure.requests"):
            self.su.execute(f"ALTER TABLE {tbl} DISABLE TRIGGER USER")
        try:
            with self.su.transaction():
                self.su.execute(
                    "INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES(%s,%s,'application/pdf')"
                    " ON CONFLICT DO NOTHING",
                    (sha, len(payload)),
                )
                self.su.execute(
                    "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,"
                    "byte_length,title,kind,category,publication_version,tombstoned)"
                    " VALUES(%s,%s,%s,%s,%s,'Doc','docs','relaybrain:document',1,%s)",
                    (self.dep, ref, store_cid, sha, len(payload), tombstoned),
                )
                self.su.execute(
                    "INSERT INTO rb_content.revisions(id,deployment_id,ref,publication_version,content_sha256)"
                    " VALUES(%s,%s,%s,1,%s)",
                    (str(uuid.uuid4()), self.dep, ref, sha),
                )
                self.su.execute(
                    "INSERT INTO rb_documents.documents(deployment_id,ref,compartment_id,owner_account,captured_by,"
                    "authority,media_type,byte_length,digestion_state,review_paused,quarantine_sha256,"
                    "quarantine_length,released_sha256,tombstoned,erased)"
                    " VALUES(%s,%s,%s,%s,'relaybrain/test','human-authored','application/pdf',%s,%s,%s,%s,%s,%s,%s,%s)",
                    (self.dep, ref, store_cid, owner_account, len(payload), digestion_state, review_paused,
                     q_sha, q_len, released_sha, tombstoned, erased),
                )
                if erasure_open:
                    self.su.execute(
                        "INSERT INTO rb_erasure.requests(id,deployment_id,ref,tombstone_version,plan)"
                        " VALUES(%s,%s,%s,1,'{}'::jsonb)",
                        (str(uuid.uuid4()), self.dep, ref),
                    )
        finally:
            for tbl in ("rb_erasure.requests", "rb_documents.documents", "rb_publication.heads",
                        "rb_content.revisions", "rb_content.objects"):
                self.su.execute(f"ALTER TABLE {tbl} ENABLE TRIGGER USER")
        return ref

    def read_assertion(self, sub, **extra):
        now = int(time.time())
        claims = {
            "iss": gf.ISSUER, "aud": gf.AUDIENCE, "act": "relayhall-core",
            "sub": sub, "grp": [], "iat": now, "nbf": now - 10, "exp": now + 30,
            "jti": secrets.token_hex(12), **extra,
        }
        return jwt.encode(claims, self.key, algorithm="EdDSA", headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"})

    def post_stats(self, body):
        resp = self.client.post("/knowledge/stats", json=body, headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(resp.status_code, 200, resp.text)
        return resp.json()

    def test_live_pg16_estate_own_digestion_isolation_and_byte_identical_concealment(self):
        sha = "a" * 64
        # Active rows across base, project, group, personal:
        self._insert_doc("base", governor_native.SHARED_STABLE_ID, gf.A, "queued")
        self._insert_doc("base", governor_native.SHARED_STABLE_ID, gf.A, "quarantined", review_paused=True)
        self._insert_doc("base", governor_native.SHARED_STABLE_ID, gf.B, "quarantined", review_paused=False, released_sha=sha)
        self._insert_doc("project", gf.P, gf.A, "done")
        self._insert_doc("group", GX, gf.A, "absent:pdf_rejected")
        # Inactive rows (excluded from both estate and own):
        self._insert_doc("base", governor_native.SHARED_STABLE_ID, gf.A, "done", tombstoned=True)
        self._insert_doc("base", governor_native.SHARED_STABLE_ID, gf.A, "done", tombstoned=True, erased=True)
        self._insert_doc("base", governor_native.SHARED_STABLE_ID, gf.A, "queued", erasure_open=True)
        # Hidden PY, hidden GY, other personal gf.C:
        self._insert_doc("project", PY, gf.C, "done")
        self._insert_doc("group", GY, gf.C, "queued")
        self._insert_doc("personal", gf.C, gf.C, "absent:magic_mismatch")

        estate = self.post_stats({"protocol_version": 2, "audience": "estate"})
        self.assertTrue(estate["broker"]["reachable"])
        # Active totals: working=3 (shared queued, shared released, GY queued), digested=2 (P done, PY done),
        # reviewPaused=1 (shared paused), failed=2 (GX absent, C absent).
        self.assertEqual(estate["digestion"], {
            "available": True, "working": 3, "digested": 2, "reviewPaused": 1, "failed": 2,
        })

        # gf.A sees shared(queued + own paused), P(done), GX(failed); gf.B's quarantined released row stays concealed
        # until promoted to done; never PY/GY/personal-C.
        own_a = self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.read_assertion("sub-A"),
            "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertEqual(own_a["digestion"], {
            "available": True, "working": 1, "digested": 1, "reviewPaused": 1, "failed": 1,
        })

        # gf.B owns the quarantined-released row in shared, sees shared(queued + own released), has no P/GX grant;
        # gf.A's paused row in shared stays concealed from gf.B!
        def snap_b():
            return json.dumps(self.post_stats({
                "protocol_version": 2, "audience": "own",
                "assertion": self.read_assertion("sub-B"),
                "filter": {"version": 2, "kinds": ["docs"]},
            }), sort_keys=True, separators=(",", ":"))

        before_b = snap_b()
        parsed_b = json.loads(before_b)
        self.assertEqual(parsed_b["digestion"], {
            "available": True, "working": 2, "digested": 0, "reviewPaused": 0, "failed": 0,
        })

        # Add more hidden PY/GY/personal-C docs + vault notes -> gf.B own response stays BYTE-FOR-BYTE IDENTICAL!
        self._insert_doc("project", PY, gf.C, "done")
        self._insert_doc("group", GY, gf.C, "quarantined", review_paused=True)
        self._insert_doc("personal", gf.C, gf.C, "queued")
        self.broker.add("knowledge/projects/py/py-extra.md", fm("PY Extra", "relayhall_project: " + PY + "\n") + "[[s1]]\n")
        self.broker.add(GY_DIR + "gy-extra.md", fm("GY Extra") + "[[s1]]\n")
        self.assertTrue(self.driver.index_keeper.refresh_once())
        self.assertEqual(snap_b(), before_b)

        # UNDEFINED_TABLE (42P01) returns None -> stats door answers available=False without faking zeros.
        class UnmigratedStore(governor_native.NativeStore):
            def writer(self_inner):
                conn = super().writer()
                orig_execute = conn.execute

                def exec_wrap(sql, params=None):
                    if "FROM rb_documents.documents" in sql:
                        raise self.psycopg.errors.UndefinedTable("missing")
                    return orig_execute(sql, params) if params is not None else orig_execute(sql)

                conn.execute = exec_wrap
                return conn

        unmig = UnmigratedStore(
            self.c, gf.ISSUER,
            {"write_conninfo_file": self.files[GOVERNOR], "read_conninfo_file": self.files[READER],
             "deployment_id": self.dep, "cas_root": str(self.cas_root), "private_markers": ["zz-marker"]},
        )
        self.assertIsNone(unmig.document_digestion_counts())
        from relaybrain import stats_door
        self.assertEqual(stats_door._digestion_response(unmig), {"available": False})

        self.assertEqual(self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.read_assertion("sub-B", adm=True),
            "filter": {"version": 2, "kinds": ["docs"]},
        })["digestion"]["reviewPaused"], 1)


if __name__ == "__main__":
    unittest.main()
