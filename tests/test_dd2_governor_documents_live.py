"""Slice DD-2 live PostgreSQL 16 tests: Governor document kind on the native store,
streaming propose, staging + janitor + restart rule + FOR UPDATE row-lock ordering,
retire (one transaction), review-release, document status, and derived-hit get revalidation [35c67cdf]."""
import base64
import concurrent.futures
import hashlib
import json
import os
import pathlib
import secrets
import shutil
import tempfile
import threading
import time
import unittest
import unittest.mock
import uuid
from pathlib import Path

import jwt
from starlette.testclient import TestClient

from relaybrain import governor, governor_native, http
from relaybrain.foundation import blobstore
from relaybrain.foundation.postgres import final_access as fa
from relaybrain.foundation.postgres import lifecycle as pg_lifecycle
from support import governor_fixture as gf
from support import pg_live
from test_dd2_governor_documents import _b64json, _make_docx, _make_pdf, _make_png, fixture_digester
from test_governor_native_live import GOVERNOR, READER, X, GovernorDatabase

DSN = pg_live.dsn()
INGEST = "relaybrain_ingest"


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class GovernorDocumentDoorLiveTests(gf.GovernorWorld, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        cls.psycopg = psycopg
        cls.store_dir = tempfile.mkdtemp(prefix="rb-dd2-live-")
        cls.cas_root = Path(cls.store_dir) / "cas"
        cls.cas_root.mkdir(mode=0o700)
        cls.staging_dir = Path(cls.store_dir) / "staging"
        cls.staging_dir.mkdir(mode=0o700)
        cls.db = GovernorDatabase("rb_dd2_")
        cls.handles = []
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.handles.append(cls.su)
            cls.su_tx = cls.db.connect(autocommit=False)
            cls.handles.append(cls.su_tx)
            cls.dep = str(uuid.uuid4())
            with cls.su.transaction():
                cls.su.execute(
                    "INSERT INTO rb_authority.deployments(id,issuer,audience,authority_generation,mapping_epoch,acl_epoch,"
                    "authority_expires_at,denied) VALUES(%s,'synthetic-issuer','synthetic-audience',0,0,0,"
                    "clock_timestamp()+interval '1 day',true)",
                    (cls.dep,),
                )
                cls.su.execute(
                    "INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)",
                    (cls.dep,),
                )
            cls.store_cids = {}
            for kind, stable in [("personal", a) for a in (gf.A, gf.B, gf.C)] + [
                ("project", p) for p in (gf.P, gf.Q, gf.R, gf.S, gf.G, X)
            ]:
                cid = str(uuid.uuid4())
                cls.su.execute(
                    "INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)"
                    " VALUES(%s,%s,%s,%s,%s,'active')",
                    (cid, cls.dep, kind, stable, "store " + stable[-3:]),
                )
                cls.store_cids[(kind, stable)] = cid
            cls.shared_store_cid = str(
                cls.su.execute(
                    "SELECT id FROM rb_authority.compartments WHERE deployment_id=%s AND kind='base' AND stable_id=%s",
                    (cls.dep, governor_native.SHARED_STABLE_ID),
                ).fetchone()[0]
            )
            cls.store_cids[("base", governor_native.SHARED_STABLE_ID)] = cls.shared_store_cid
            cls.public_store_cid = str(
                cls.su.execute(
                    "SELECT id FROM rb_authority.compartments WHERE deployment_id=%s AND kind='base' AND stable_id=%s",
                    (cls.dep, governor_native.PUBLIC_STABLE_ID),
                ).fetchone()[0]
            )
            cls.store_cids[("base", governor_native.PUBLIC_STABLE_ID)] = cls.public_store_cid

            cls.files = {}
            for role in (GOVERNOR, READER, INGEST):
                cls.db.passwords[role] = secrets.token_hex(16)
                cls.db._password(cls.psycopg.sql, role)
                path = Path(cls.store_dir) / (role + ".conninfo")
                path.write_text(cls.db.login_conninfo(role))
                path.chmod(0o600)
                cls.files[role] = str(path)
            cls.ingest = pg_live.login_retry(lambda: cls.db.login(INGEST))
            cls.handles.append(cls.ingest)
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
            {"id": X, "label": "Project X", "active": True, "grants": [g(gf.A, "read"), g(gf.A, "write"), g(gf.B, "read"), g(gf.B, "write")]},
        ]

    def setUp(self):
        super().setUp()
        tables = (
            "rb_notes.links",
            "rb_notes.notes",
            "rb_documents.documents",
            "rb_governor.document_proposals",
            "rb_governor.proposals",
            "rb_governor.jti",
            "rb_governor.ledger",
            "rb_jobs.outbox",
            "rb_model.projections",
            "rb_model.chunks",
            "rb_model.vector_artifacts",
            "rb_model.processing_generations",
            "rb_provider.configs",
            "rb_lexical.lexical_chunks",
            "rb_lexical.entries",
            "rb_content.revisions",
            "rb_publication.heads",
            "rb_content.objects",
        )
        for table in tables:
            self.su.execute("ALTER TABLE " + table + " DISABLE TRIGGER USER")
        for table in tables:
            self.su.execute("DELETE FROM " + table)
        for table in tables:
            self.su.execute("ALTER TABLE " + table + " ENABLE TRIGGER USER")
        for child in self.cas_root.iterdir():
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)
        for child in self.staging_dir.iterdir():
            child.unlink(missing_ok=True)
        self.rebuild_governor()

    def rebuild_governor(self, **over):
        if hasattr(self, "client") and getattr(self.client, "exit_stack", None) is not None:
            self.client.__exit__(None, None, None)
        native_cfg = {
            "write_conninfo_file": self.files[GOVERNOR],
            "read_conninfo_file": self.files[READER],
            "deployment_id": self.dep,
            "cas_root": str(self.cas_root),
            "private_markers": ["zz-private-marker-zz"],
            "daily_commits_total": 400,
        }
        cfg = {"target": "native", "native": native_cfg, **over}
        self.gov = governor.Governor(self.c, self.g, self.s, None, cfg)
        self.assertIsNone(self.gov.digester)        # production default until DD-3 (binary types refused)
        self.gov.digester = fixture_digester
        self.client = TestClient(http.application(self.s, self.gov))
        self.client.__enter__()

    def doc_wa(self, op="propose", sub="sub-A", payload=None, dsh=None, dln=None, task=gf.P, **extra):
        changes = {"knd": "document", **extra}
        if op == "propose" and (payload is not None or dsh is not None or dln is not None):
            if payload is not None and dsh is None:
                dsh = hashlib.sha256(payload).hexdigest()
            if payload is not None and dln is None:
                dln = len(payload)
            if dsh is not None:
                changes["dsh"] = dsh
            if dln is not None:
                changes["dln"] = dln
        return self.wa(op, sub=sub, task=task, **changes)

    def put_doc_propose(self, payload: bytes, meta: dict, *, assertion: str | None = None, sub: str = "sub-A",
                        task: str | None = gf.P):
        token = assertion if assertion is not None else self.doc_wa("propose", sub=sub, payload=payload, task=task)
        headers = {
            "Authorization": "Bearer " + self.secret,
            "Content-Type": "application/octet-stream",
            "X-RH-Write-Assertion": token,
            "X-RH-Document-Meta": _b64json(meta),
        }
        return self.client.put("/knowledge/write/document/propose", content=payload, headers=headers)

    def read_assertion(self, sub="sub-A", **extra):
        now = int(time.time())
        claims = {
            "iss": gf.ISSUER,
            "aud": gf.AUDIENCE,
            "act": "relayhall-core",
            "sub": sub,
            "grp": [],
            "iat": now,
            "nbf": now - 10,
            "exp": now + 30,
            "jti": secrets.token_hex(12),
            **extra,
        }
        return jwt.encode(claims, self.key, algorithm="EdDSA", headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"})

    def post_doc_status(self, ref: str, *, sub: str = "sub-A", compartment_id: str | None = None, **claim_extra):
        body = {
            "protocol_version": 2,
            "assertion": self.read_assertion(sub=sub, **claim_extra),
            "ref": ref,
        }
        if compartment_id is not None:
            body["compartment_id"] = compartment_id
        return self.client.post(
            "/knowledge/document/status",
            json=body,
            headers={"Authorization": "Bearer " + self.secret},
        )

    def lift_binary_rule(self):
        """S2 (stand-alone design v0.2 G1): the door writes a binary document to a personal target only. Tests whose
        subject is what happens to a STORED non-personal binary document (digestion, retire, review release, read-plane
        revalidation; one written before S2 or released after L8) lift that write-side rule for the whole test, on the
        class so a restarted Governor keeps it lifted. The rule has its own tests (test_governor_split test_s2_*)."""
        lift = unittest.mock.patch.object(governor.Governor, "_doc_binary_admitted", lambda self, target, media_type: None)
        lift.start()
        self.addCleanup(lift.stop)

    def test_streaming_propose_preview_commit_and_restart_and_janitor_rules(self):
        self.lift_binary_rule()
        pdf = _make_pdf("Governed PDF content for native store", pages=3)
        p_cid = self.cid("project", gf.P)
        r_prop = self.put_doc_propose(
            pdf,
            {
                "media_type": "application/pdf",
                "target": {"kind": "compartment", "id": p_cid},
                "original_filename": "design-spec.pdf",
            },
        )
        self.assertEqual(r_prop.status_code, 200, r_prop.text)
        prop = r_prop.json()
        pid = prop["proposal_id"]

        # Verify row in rb_governor.document_proposals and staged file on disk
        row = self.su.execute(
            "SELECT state, staging_name, original_filename, sample, byte_length, sha256"
            " FROM rb_governor.document_proposals WHERE deployment_id=%s AND proposal_id=%s",
            (self.dep, pid),
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row[0], "open")
        self.assertTrue((self.staging_dir / row[1]).is_file())
        self.assertIsNotNone(row[2])
        self.assertIsNotNone(row[3])

        # Preview re-resolves audience and updates preview_digest
        prev = self.preview(pid, status=200, assertion=self.doc_wa("preview", sub="sub-A"))
        self.assertEqual(prev["preview_digest"], prop["preview_digest"])

        # Commit writes CAS file, head, revision, rb_documents.documents row, the document's digest outbox row,
        # clears sample and original_filename from proposal row, and unlinks staging file
        comm = self.call(
            "commit",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("commit", sub="sub-A"),
                "proposal_id": pid,
                "preview_digest": prev["preview_digest"],
            },
            status=200,
        )
        self.assertEqual(comm["status"], "committed")
        ref = comm["ref"]
        self.assertRegex(ref, r"^doc/[0-9a-f]{32}$")
        self.assertEqual(comm["digestion"], "queued")

        # Proposal row has state='committed', sample=NULL, original_filename=NULL, and staging file unlinked
        prop_after = self.su.execute(
            "SELECT state, sample, original_filename FROM rb_governor.document_proposals"
            " WHERE deployment_id=%s AND proposal_id=%s",
            (self.dep, pid),
        ).fetchone()
        self.assertEqual(prop_after, ("committed", None, None))
        self.assertFalse((self.staging_dir / row[1]).exists())

        # rb_documents.documents row has original_filename, digestion_state='queued', byte_length, page_count=3
        doc_row = self.su.execute(
            "SELECT owner_account, media_type, byte_length, page_count, original_filename, digestion_state, tombstoned"
            " FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
            (self.dep, ref),
        ).fetchone()
        self.assertEqual(doc_row[0], gf.A)
        self.assertEqual(doc_row[1], "application/pdf")
        self.assertEqual(doc_row[2], len(pdf))
        self.assertEqual(doc_row[3], 3)
        self.assertIn("design-spec.pdf", doc_row[4])
        self.assertEqual(doc_row[5], "queued")
        self.assertIs(doc_row[6], False)

        # Outbox row naming this document's digest job enqueued: 'documents/digest/<deployment>/<ref>' (DD-4 round 2)
        outbox_kinds = [
            r[0] for r in self.su.execute("SELECT effect_kind FROM rb_jobs.outbox").fetchall()
        ]
        self.assertIn("documents/digest/%s/%s" % (self.dep, ref), outbox_kinds)

        # Restart rule: an open proposal is marked expired (sample & original_filename cleared) and unlinked on startup
        r_prop2 = self.put_doc_propose(
            _make_pdf("Second PDF", pages=1),
            {"media_type": "application/pdf", "original_filename": "open-at-restart.pdf"},
        )
        self.assertEqual(r_prop2.status_code, 200)
        pid2 = r_prop2.json()["proposal_id"]
        staging2 = self.su.execute(
            "SELECT staging_name FROM rb_governor.document_proposals WHERE deployment_id=%s AND proposal_id=%s",
            (self.dep, pid2),
        ).fetchone()[0]
        self.assertTrue((self.staging_dir / staging2).is_file())

        # Rebuild Governor -> simulates startup
        self.rebuild_governor()
        row2_after = self.su.execute(
            "SELECT state, sample, original_filename FROM rb_governor.document_proposals"
            " WHERE deployment_id=%s AND proposal_id=%s",
            (self.dep, pid2),
        ).fetchone()
        self.assertEqual(row2_after, ("expired", None, None))
        self.assertFalse((self.staging_dir / staging2).exists())

        # Attempting to commit pid2 after restart returns 410 proposal_expired
        r_comm2 = self.call(
            "commit",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("commit", sub="sub-A"),
                "proposal_id": pid2,
                "preview_digest": r_prop2.json()["preview_digest"],
            },
            status=410,
        )
        self.assertEqual(r_comm2["code"], "proposal_expired")

        # Janitor rule: expires open proposals past expires_at under FOR UPDATE and unlinks orphan staging files > 600s
        r_prop3 = self.put_doc_propose(
            _make_pdf("Third PDF", pages=1),
            {"media_type": "application/pdf", "original_filename": "to-expire.pdf"},
        )
        pid3 = r_prop3.json()["proposal_id"]
        staging3 = self.su.execute(
            "SELECT staging_name FROM rb_governor.document_proposals WHERE deployment_id=%s AND proposal_id=%s",
            (self.dep, pid3),
        ).fetchone()[0]
        # Force expires_at into the past and create an old orphan file
        self.su.execute(
            "UPDATE rb_governor.document_proposals SET expires_at = clock_timestamp() - interval '10 seconds'"
            " WHERE deployment_id=%s AND proposal_id=%s",
            (self.dep, pid3),
        )
        orphan_file = self.staging_dir / "rb-tmp-99999-deadbeefdeadbeefdeadbeefdeadbeef"
        orphan_file.write_bytes(b"orphan")
        old_time = time.time() - 605
        os.utime(orphan_file, (old_time, old_time))

        self.gov.run_document_janitor()
        row3_after = self.su.execute(
            "SELECT state, sample, original_filename FROM rb_governor.document_proposals"
            " WHERE deployment_id=%s AND proposal_id=%s",
            (self.dep, pid3),
        ).fetchone()
        self.assertEqual(row3_after, ("expired", None, None))
        self.assertFalse((self.staging_dir / staging3).exists())
        self.assertFalse(orphan_file.exists())

    def test_round2_knd_janitor_store_retire_owner_and_status_compartment(self):
        """Review round 1 fixes against real PostgreSQL: blocker 2 (knd), and the surviving mutants R6 (janitor
        expiry predicate), R8 (status compartment check) and R3 (store-level retire owner check)."""
        x_cid = self.cid("project", X)
        md = b"# Round two\n\nA governed markdown original for project X.\n"
        prop = self.put_doc_propose(md, {"media_type": "text/markdown", "target": {"kind": "compartment", "id": x_cid}},
                                    task=X)
        self.assertEqual(prop.status_code, 200, prop.text)
        prop = prop.json()
        pid = prop["proposal_id"]
        docs = lambda: self.su.execute("SELECT count(*) FROM rb_documents.documents WHERE deployment_id=%s",
                                       (self.dep,)).fetchone()[0]

        # 1. blocker 2: an assertion without knd (a note assertion, RB-11:181) or with knd=note neither previews nor
        #    commits a document proposal; nothing is written and the proposal stays open
        for changes in ({}, {"knd": "note"}):
            with self.subTest(changes=changes):
                r = self.call("preview", {"protocol_version": 1, "proposal_id": pid,
                                          "assertion": self.wa("preview", sub="sub-A", task=X, **changes)}, status=403)
                self.assertEqual(r["code"], "assertion_invalid")
                r = self.call("commit", {"protocol_version": 1, "proposal_id": pid, "preview_digest": prop["preview_digest"],
                                         "assertion": self.wa("commit", sub="sub-A", task=X, **changes)}, status=403)
                self.assertEqual(r["code"], "assertion_invalid")
        self.assertEqual(docs(), 0)

        # 2. R6: the janitor expires only proposals past expires_at; a live proposal and its staged file survive it
        row = self.su.execute("SELECT state, staging_name, original_filename IS NULL, sample IS NULL"
                              " FROM rb_governor.document_proposals WHERE deployment_id=%s AND proposal_id=%s",
                              (self.dep, pid)).fetchone()
        self.assertEqual((row[0], row[3]), ("open", False))
        self.gov.run_document_janitor()
        after = self.su.execute("SELECT state, sample IS NULL FROM rb_governor.document_proposals"
                                " WHERE deployment_id=%s AND proposal_id=%s", (self.dep, pid)).fetchone()
        self.assertEqual(after, ("open", False))
        self.assertTrue((self.staging_dir / row[1]).is_file())
        prev = self.call("preview", {"protocol_version": 1, "proposal_id": pid,
                                     "assertion": self.doc_wa("preview", sub="sub-A", task=X)}, status=200)
        comm = self.call("commit", {"protocol_version": 1, "proposal_id": pid, "preview_digest": prev["preview_digest"],
                                    "assertion": self.doc_wa("commit", sub="sub-A", task=X)}, status=200)
        ref = comm["ref"]
        self.assertEqual(docs(), 1)

        # 3. R8: a reader whose scope does not admit the document's compartment (sub-C has nothing on X) is refused
        #    with the exact bytes of an absent ref, administrator claim or not; a project reader (sub-B) is answered
        absent = self.post_doc_status("doc/" + "e" * 32, sub="sub-C")
        for extra in ({}, {"adm": True}):
            outsider = self.post_doc_status(ref, sub="sub-C", **extra)
            self.assertEqual((outsider.status_code, outsider.content), (absent.status_code, absent.content))
        self.assertEqual(absent.status_code, 403)
        reader = self.post_doc_status(ref, sub="sub-B")
        self.assertEqual((reader.status_code, reader.json()["digestion_state"]), (200, "queued"))

        # 4. R3: the store re-checks the owner inside the retire transaction. A retire proposal row whose account is
        #    not the document's owner is refused not_own_note by the store itself, and nothing changes
        rp = self.call("propose", {"protocol_version": 1, "kind": "document", "action": "retire", "ref": ref,
                                   "assertion": self.doc_wa("propose", sub="sub-A", task=X)}, status=200)
        p = self.gov._load_doc_proposal(rp["proposal_id"])
        self.assertEqual(p["account"], gf.A)
        event = {"decision_id": str(uuid.uuid4()), "op": "commit", "phase": "write-commit", "decision": "allow",
                 "reason": "allowed"}
        with self.assertRaises(governor.Refusal) as caught:
            self.gov.native.commit_document_retire(dict(p, account=gf.B), ref, event, self.gov.state,
                                                   time.monotonic() + 5)
        self.assertEqual(caught.exception.code, "not_own_note")
        state = self.su.execute(
            "SELECT d.tombstoned, h.tombstoned, p.state FROM rb_documents.documents d"
            " JOIN rb_publication.heads h ON h.deployment_id=d.deployment_id AND h.ref=d.ref"
            " JOIN rb_governor.document_proposals p ON p.deployment_id=d.deployment_id AND p.proposal_id=%s"
            " WHERE d.deployment_id=%s AND d.ref=%s", (rp["proposal_id"], self.dep, ref)).fetchone()
        self.assertEqual(state, (False, False, "open"))
        done = self.call("commit", {"protocol_version": 1, "proposal_id": rp["proposal_id"],
                                    "preview_digest": rp["preview_digest"],
                                    "assertion": self.doc_wa("commit", sub="sub-A", task=X)}, status=200)
        self.assertEqual(done["status"], "committed")
        self.assertIs(self.su.execute("SELECT tombstoned FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
                                      (self.dep, ref)).fetchone()[0], True)

    def test_retire_one_transaction_and_review_release_and_read_plane_revalidation(self):
        self.lift_binary_rule()
        # 1. Create a document in project X (owned by A, readable and writable by A and B)
        pdf = _make_pdf("Confidential architecture document", pages=2)
        p_cid = self.cid("project", X)
        prop = self.put_doc_propose(
            pdf,
            {"media_type": "application/pdf", "target": {"kind": "compartment", "id": p_cid}},
            task=X,
        ).json()
        comm = self.call(
            "commit",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("commit", sub="sub-A", task=X),
                "proposal_id": prop["proposal_id"],
                "preview_digest": prop["preview_digest"],
            },
            status=200,
        )
        ref = comm["ref"]
        derived_ref = ref + ".text"
        store_p_cid = self.store_cids[("project", X)]

        # 2. Simulate ingest publishing a derived head doc/<32 hex>.text
        derived_bytes = b"Extracted text from confidential architecture document"
        derived_sha = hashlib.sha256(derived_bytes).hexdigest()
        staged_derived = self.staging_dir / ("derived-" + secrets.token_hex(8))
        staged_derived.write_bytes(derived_bytes)
        os.chmod(staged_derived, 0o400)

        def ingest_work(tx, _obj_ref):
            tx.execute(
                "INSERT INTO rb_publication.heads("
                "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                ") VALUES (%s,%s,%s,%s,%s,'Derived','docs','relaybrain:document-text',1,false)",
                (self.dep, derived_ref, store_p_cid, derived_sha, len(derived_bytes)),
            )
            tx.execute(
                "INSERT INTO rb_content.revisions(id,deployment_id,ref,publication_version,content_sha256)"
                " VALUES (%s,%s,%s,1,%s)",
                (str(uuid.uuid4()), self.dep, derived_ref, derived_sha),
            )

        if int(self.ingest.info.transaction_status) != 0:
            self.ingest.rollback()
        blobstore.CasWriter(self.cas_root).commit_staged(
            self.ingest,
            staged_derived,
            digest=derived_sha,
            byte_length=len(derived_bytes),
            media_type="text/markdown",
            db_work=ingest_work,
        )
        self.su.execute("ALTER TABLE rb_documents.documents DISABLE TRIGGER USER")
        self.su.execute(
            "UPDATE rb_documents.documents SET digestion_state='done', derived_ref=%s, derived_sha256=%s,"
            " enriched_by='pdfium@1.0;truncated=true' WHERE deployment_id=%s AND ref=%s",
            (derived_ref, derived_sha, self.dep, ref),
        )
        self.su.execute("ALTER TABLE rb_documents.documents ENABLE TRIGGER USER")

        # Both original and derived heads are admitted by final_access._head when live and unpaused
        with pg_lifecycle._transaction(self.su_tx) as cur:
            self.assertIsNotNone(fa._head(cur, self.dep, ref))
            self.assertIsNotNone(fa._head(cur, self.dep, derived_ref))
        non_owner_unpaused = self.post_doc_status(ref, sub="sub-B").json()
        self.assertEqual(non_owner_unpaused["status"], "ok")
        self.assertNotIn("review_paused", non_owner_unpaused)
        self.assertNotIn("quarantined", non_owner_unpaused)

        # Status returns digestion_state='done', derived_ref, truncated=True to both A (owner) and B (project reader)
        st_a = self.post_doc_status(ref, sub="sub-A").json()
        st_b = self.post_doc_status(ref, sub="sub-B").json()
        self.assertEqual(st_a["status"], "ok")
        self.assertEqual(st_a["digestion_state"], "done")
        self.assertEqual(st_a["derived_ref"], derived_ref)
        self.assertIs(st_a["truncated"], True)
        self.assertEqual(st_b["status"], "ok")

        # 3. Quarantine & Pause the document (as happens on secret hit in post-commit digestion)
        quar_sha = hashlib.sha256(b"quarantined-derived-text").hexdigest()
        self.su.execute("ALTER TABLE rb_documents.documents DISABLE TRIGGER USER")
        self.su.execute(
            "UPDATE rb_documents.documents SET digestion_state='quarantined', review_paused=true,"
            " quarantine_sha256=%s, quarantine_length=24 WHERE deployment_id=%s AND ref=%s",
            (quar_sha, self.dep, ref),
        )
        self.su.execute("ALTER TABLE rb_documents.documents ENABLE TRIGGER USER")

        # Derived-hit & get revalidation: BOTH original AND derived head (even though derived head tombstoned=false!)
        # are refused by final_access._head when original has review_paused=true!
        with pg_lifecycle._transaction(self.su_tx) as cur:
            self.assertIsNone(fa._head(cur, self.dep, ref))
            self.assertIsNone(fa._head(cur, self.dep, derived_ref))

        # Status disclosure rule (§9.3, N9):
        # - Owner (sub-A) and Administrator (sub-B with adm=True) see review_paused=True and quarantined=True.
        # - Non-owner project reader (sub-B without admin) gets the EXACT same non-disclosing refusal bytes
        #   as for an absent document!
        absent_status = self.post_doc_status("doc/" + "f" * 32, sub="sub-B")
        non_owner_paused = self.post_doc_status(ref, sub="sub-B")
        self.assertEqual(non_owner_paused.status_code, absent_status.status_code)
        self.assertEqual(non_owner_paused.content, absent_status.content)
        self.assertEqual(non_owner_paused.json()["status"], "refused")

        owner_paused = self.post_doc_status(ref, sub="sub-A").json()
        self.assertEqual(owner_paused["status"], "ok")
        self.assertIs(owner_paused["review_paused"], True)
        self.assertIs(owner_paused["quarantined"], True)

        admin_paused = self.post_doc_status(ref, sub="sub-B", adm=True).json()
        self.assertEqual(admin_paused["status"], "ok")
        self.assertIs(admin_paused["review_paused"], True)
        self.assertIs(admin_paused["quarantined"], True)

        # 4. Review-Release (§7.5):
        # Without rel=True and via='session', refused with 403 not_released_by_owner
        for bad_claims in ({"rel": False, "via": "session"}, {"rel": True, "via": "agent"}, {"via": "session"}):
            r_bad_rel = self.call(
                "propose",
                {
                    "protocol_version": 1,
                    "assertion": self.doc_wa("propose", sub="sub-A", **bad_claims),
                    "kind": "document",
                    "action": "review-release",
                    "ref": ref,
                },
                status=403,
            )
            self.assertEqual(r_bad_rel["code"], "not_released_by_owner")

        # With rel=True and via='session', propose -> preview -> commit succeeds
        rel_prop = self.call(
            "propose",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("propose", sub="sub-A", rel=True, via="session"),
                "kind": "document",
                "action": "review-release",
                "ref": ref,
            },
            status=200,
        )
        self.assertIs(rel_prop["preview"]["reads_resume"], True)
        self.assertEqual(rel_prop["preview"]["quarantine_sha256"], quar_sha)

        rel_prev = self.preview(rel_prop["proposal_id"], status=200, assertion=self.doc_wa("preview", sub="sub-A"))
        rel_comm = self.call(
            "commit",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("commit", sub="sub-A", via="session"),
                "proposal_id": rel_prop["proposal_id"],
                "preview_digest": rel_prev["preview_digest"],
            },
            status=200,
        )
        self.assertEqual(rel_comm["status"], "committed")
        self.assertEqual(rel_comm["released_sha256"], quar_sha)
        self.assertIs(rel_comm["review_paused"], False)

        # Verify DB state after review-release: review_paused=false, released_sha256=quar_sha, heads readable again
        doc_released = self.su.execute(
            "SELECT review_paused, released_sha256 FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
            (self.dep, ref),
        ).fetchone()
        self.assertEqual(doc_released, (False, quar_sha))
        with pg_lifecycle._transaction(self.su_tx) as cur:
            self.assertIsNotNone(fa._head(cur, self.dep, ref))
            self.assertIsNotNone(fa._head(cur, self.dep, derived_ref))

        # 5. Retire (§10, B2):
        # Non-owner (sub-B) refused with 403 not_own_note
        r_not_own = self.call(
            "propose",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("propose", sub="sub-B"),
                "kind": "document",
                "action": "retire",
                "ref": ref,
            },
            status=403,
        )
        self.assertEqual(r_not_own["code"], "not_own_note")

        # Owner (sub-A) retires in one transaction: updates original head, derived head, and rb_documents.documents
        ret_prop = self.call(
            "propose",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("propose", sub="sub-A"),
                "kind": "document",
                "action": "retire",
                "ref": ref,
            },
            status=200,
        )
        ret_prev = self.preview(ret_prop["proposal_id"], status=200, assertion=self.doc_wa("preview", sub="sub-A"))
        ret_comm = self.call(
            "commit",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("commit", sub="sub-A"),
                "proposal_id": ret_prop["proposal_id"],
                "preview_digest": ret_prev["preview_digest"],
            },
            status=200,
        )
        self.assertEqual(ret_comm["status"], "committed")

        orig_h = self.su.execute(
            "SELECT tombstoned, publication_version FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
            (self.dep, ref),
        ).fetchone()
        deriv_h = self.su.execute(
            "SELECT tombstoned, publication_version FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
            (self.dep, derived_ref),
        ).fetchone()
        doc_tomb = self.su.execute(
            "SELECT tombstoned FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s",
            (self.dep, ref),
        ).fetchone()[0]
        self.assertEqual(orig_h, (True, 2))
        self.assertEqual(deriv_h, (True, 2))
        self.assertIs(doc_tomb, True)

        # Defence-in-depth revalidation check: even if derived head's tombstoned were false, an original that is
        # tombstoned causes final_access._head(derived_ref) to return None!
        self.su.execute("ALTER TABLE rb_publication.heads DISABLE TRIGGER USER")
        self.su.execute(
            "UPDATE rb_publication.heads SET tombstoned=false WHERE deployment_id=%s AND ref=%s",
            (self.dep, derived_ref),
        )
        self.su.execute("ALTER TABLE rb_publication.heads ENABLE TRIGGER USER")
        with pg_lifecycle._transaction(self.su_tx) as cur:
            self.assertIsNone(fa._head(cur, self.dep, derived_ref))

        # 6. Insert-time staging ceiling enforcement under PG advisory lock (TOCTOU race closure, §4)
        self.rebuild_governor()
        self.gov.configure_documents(
            cas_root=self.cas_root,
            staging_dir=self.staging_dir,
            max_bytes=10 * 1024 * 1024,
            max_open_proposals_per_account=2,
            max_staged_bytes_per_account=128 * 1024 * 1024,
            max_staged_bytes_global=512 * 1024 * 1024,
            daily_bytes=1024 * 1024 * 1024,
            min_free_bytes=2 * 1024 * 1024 * 1024,
        )
        pdf_race = _make_pdf("Live TOCTOU race test", pages=1)
        orig_probe = self.gov._probe_fn

        def race_fill_db_during_probe(path, mt):
            res = orig_probe(path, mt)
            # Simulate two concurrent proposals inserted into rb_governor.document_proposals by another process
            # after pre-stream open_document_counts() passed but before insert_document_proposal() runs!
            for idx in range(2):
                self.gov.native.insert_document_proposal(
                    {
                        "proposal_id": f"concurrent-db-prop-{idx}",
                        "sub": "sub-A",
                        "account": gf.A,
                        "acting_principal": "sub-A",
                        "target_compartment": self.store_cids[("personal", gf.A)],
                        "sha256": hashlib.sha256(pdf_race).hexdigest(),
                        "byte_length": len(pdf_race),
                        "media_type": "application/pdf",
                        "staging_name": f"concurrent-stage-{idx}",
                        "original_filename": f"concurrent-{idx}.pdf",
                        "probe_verdicts": {"active_content": "clean"},
                        "sample": None,
                        "preview_digest": "a" * 64,
                        "expires": int(time.time()) + 500,
                    },
                    {
                        "decision_id": str(uuid.uuid4()),
                        "op": "propose",
                        "phase": "decision",
                        "decision": "allow",
                        "reason": "allowed",
                    },
                    self.gov.state,
                    max_open_proposals_per_account=2,
                )
            return res

        self.gov._probe_fn = race_fill_db_during_probe
        try:
            r_toctou = self.put_doc_propose(pdf_race, {"media_type": "application/pdf"})
            self.assertEqual((r_toctou.status_code, r_toctou.json()["code"]), (429, "staging_full"))
            # Open proposal count in PostgreSQL did NOT exceed 2, and the refused proposal unlinked its staging file!
            open_cnt = self.su.execute(
                "SELECT count(*) FROM rb_governor.document_proposals WHERE deployment_id=%s AND account=%s AND state='open'",
                (self.dep, gf.A),
            ).fetchone()[0]
            self.assertEqual(open_cnt, 2)
            self.assertEqual(list(self.staging_dir.glob("rb-tmp-*")), [])
        finally:
            self.gov._probe_fn = orig_probe
            self.gov.startup_expire_documents()
            self.rebuild_governor()

        # 7. R-b database authorization statement join in lexical.py (QUERY & QUERY_CHUNKS) and vector_search.py (§9.1)
        from relaybrain.foundation.postgres import lexical as pg_lexical
        from relaybrain.foundation.postgres import vector_search as pg_vs

        # Create and commit a fresh document, then insert a derived head + lexical entry + chunk + vector projection
        r_doc_search = self.put_doc_propose(
            _make_pdf("Searchable governed document", pages=1),
            {"media_type": "application/pdf", "original_filename": "searchable.pdf", "target": {"kind": "compartment", "id": p_cid}},
            task=X,
        )
        self.assertEqual(r_doc_search.status_code, 200)
        p_search = r_doc_search.json()
        prev_search = self.preview(p_search["proposal_id"], status=200, assertion=self.doc_wa("preview", sub="sub-A"))
        comm_search = self.call(
            "commit",
            {
                "protocol_version": 1,
                "assertion": self.doc_wa("commit", sub="sub-A", task=X),
                "proposal_id": p_search["proposal_id"],
                "preview_digest": prev_search["preview_digest"],
            },
            status=200,
        )
        doc_ref = comm_search["ref"]
        doc_text_ref = doc_ref + ".text"
        comp_a = store_p_cid
        text_bytes = b"uniquelexemexyzzy"
        text_sha = hashlib.sha256(text_bytes).hexdigest()
        rev_id = str(uuid.uuid4())
        gen_id = str(uuid.uuid4())
        staged_search = self.staging_dir / ("derived-search-" + secrets.token_hex(8))
        staged_search.write_bytes(text_bytes)
        os.chmod(staged_search, 0o400)

        def ingest_search_work(tx, _obj_ref):
            tx.execute(
                "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned)"
                " VALUES(%s,%s,%s,%s,17,'searchable.pdf','docs','relaybrain:document-text',1,false)",
                (self.dep, doc_text_ref, comp_a, text_sha),
            )
            tx.execute(
                "INSERT INTO rb_content.revisions(id,deployment_id,ref,publication_version,content_sha256)"
                " VALUES(%s,%s,%s,1,%s)",
                (rev_id, self.dep, doc_text_ref, text_sha),
            )
            tx.execute(
                "INSERT INTO rb_lexical.lexical_chunks(deployment_id,revision_id,ordinal,chunker_spec,content_hash,offsets,search_config,projection_version,lexemes)"
                " VALUES(%s,%s,0,'synthetic-chunker/1',%s,'{\"start\":0,\"end\":17}'::jsonb,'simple',1,to_tsvector('simple'::regconfig,'uniquelexemexyzzy'))",
                (self.dep, rev_id, text_sha),
            )

        blobstore.CasWriter(self.cas_root).commit_staged(
            self.ingest,
            staged_search,
            digest=text_sha,
            byte_length=len(text_bytes),
            media_type="text/markdown",
            db_work=ingest_search_work,
        )
        self.su.execute(
            "INSERT INTO rb_lexical.entries(deployment_id,ref,publication_version,content_sha256,search_config,projection_version,lexemes)"
            " VALUES(%s,%s,1,%s,'simple',1,to_tsvector('simple'::regconfig,'uniquelexemexyzzy'))",
            (self.dep, doc_text_ref, text_sha),
        )

        self.su.execute(
            "INSERT INTO rb_provider.configs(deployment_id,config_digest,fingerprint,schema_version,secret_ref,egress_policy,activation,config)"
            " VALUES(%s,%s,%s,1,'secret-ref:fixture/dd2','disabled','fixture','{\"secret_ref\":\"secret-ref:fixture/dd2\"}'::jsonb)",
            (self.dep, text_sha, text_sha),
        )
        self.su.execute(
            "INSERT INTO rb_model.processing_generations(deployment_id,id,parser_spec,chunker_spec,provider_config_id,embedding_fingerprint,dimensions,metric)"
            " VALUES(%s,%s,'synthetic-parser/1','synthetic-chunker/1',%s,%s,4,'cosine')",
            (self.dep, gen_id, text_sha, text_sha),
        )
        self.su.execute(
            "INSERT INTO rb_model.chunks(deployment_id,revision_id,generation_id,ordinal,content_hash,offsets,context_hash)"
            " VALUES(%s,%s,%s,0,%s,'{\"start\":0,\"end\":17}'::jsonb,%s)",
            (self.dep, rev_id, gen_id, text_sha, text_sha),
        )
        self.su.execute(
            "INSERT INTO rb_model.vector_artifacts(deployment_id,embedding_fingerprint,input_hash,vector_blob_hash,dimensions)"
            " VALUES(%s,%s,%s,%s,4)",
            (self.dep, text_sha, text_sha, text_sha),
        )
        self.su.execute(
            "INSERT INTO rb_model.projections(deployment_id,generation_id,revision_id,ordinal,embedding_fingerprint,input_hash,embedding)"
            " VALUES(%s,%s,%s,0,%s,%s,'[1,0,0,0]'::public.vector)",
            (self.dep, gen_id, rev_id, text_sha, text_sha),
        )

        exact_sql, index_sql = pg_vs.statements(4, "cosine")
        vs_params = {
            "deployment": self.dep,
            "generation": gen_id,
            "scope": [comp_a],
            "kinds": ["docs"],
            "categories": ["relaybrain:document-text"],
            "vector": "[1,0,0,0]",
            "limit": 10,
            "cap": 10,
            "candidates": 25,
        }

        def _query_all():
            lex_e = [
                r[0]
                for r in self.su.execute(
                    pg_lexical.QUERY,
                    ("uniquelexemexyzzy", self.dep, [comp_a], ["docs"], ["relaybrain:document-text"], ["relaybrain:document-text"], 10),
                ).fetchall()
            ]
            lex_c = [
                r[0]
                for r in self.su.execute(
                    pg_lexical.QUERY_CHUNKS,
                    ("uniquelexemexyzzy", self.dep, [comp_a], ["docs"], ["relaybrain:document-text"], ["relaybrain:document-text"], 10),
                ).fetchall()
            ]
            v_cnt = self.su.execute(pg_vs.COUNT_SQL, vs_params, prepare=False).fetchone()[0]
            v_ex = [r[0] for r in self.su.execute(exact_sql, vs_params, prepare=False).fetchall()]
            v_ix = [r[0] for r in self.su.execute(index_sql, vs_params, prepare=False).fetchall() if r[0] is not None]
            return lex_e, lex_c, v_cnt, v_ex, v_ix

        # While original document is live and not review_paused / tombstoned / erased, all 5 SQL statements admit doc_text_ref
        self.assertEqual(_query_all(), ([doc_text_ref], [doc_text_ref], 1, [doc_text_ref], [doc_text_ref]))

        # When original document is review_paused, tombstoned, or erased (even if derived head tombstoned=false),
        # all 5 SQL statements exclude doc_text_ref directly in SQL!
        for col in ("review_paused", "tombstoned"):
            with self.subTest(disqualifier=col):
                self.su.execute("ALTER TABLE rb_documents.documents DISABLE TRIGGER USER")
                self.su.execute(
                    f"UPDATE rb_documents.documents SET {col}=true WHERE deployment_id=%s AND ref=%s",
                    (self.dep, doc_ref),
                )
                self.su.execute("ALTER TABLE rb_documents.documents ENABLE TRIGGER USER")
                try:
                    self.assertEqual(_query_all(), ([], [], 0, [], []))
                finally:
                    self.su.execute("ALTER TABLE rb_documents.documents DISABLE TRIGGER USER")
                    self.su.execute(
                        f"UPDATE rb_documents.documents SET {col}=false WHERE deployment_id=%s AND ref=%s",
                        (self.dep, doc_ref),
                    )
                    self.su.execute("ALTER TABLE rb_documents.documents ENABLE TRIGGER USER")

        with self.subTest(disqualifier="head_tombstoned"):
            self.su.execute("ALTER TABLE rb_publication.heads DISABLE TRIGGER USER")
            self.su.execute(
                "UPDATE rb_publication.heads SET tombstoned=true WHERE deployment_id=%s AND ref=%s",
                (self.dep, doc_ref),
            )
            self.su.execute("ALTER TABLE rb_publication.heads ENABLE TRIGGER USER")
            try:
                self.assertEqual(_query_all(), ([], [], 0, [], []))
            finally:
                self.su.execute("ALTER TABLE rb_publication.heads DISABLE TRIGGER USER")
                self.su.execute(
                    "UPDATE rb_publication.heads SET tombstoned=false WHERE deployment_id=%s AND ref=%s",
                    (self.dep, doc_ref),
                )
                self.su.execute("ALTER TABLE rb_publication.heads ENABLE TRIGGER USER")

        with self.subTest(disqualifier="erased"):
            self.su.execute("ALTER TABLE rb_documents.documents DISABLE TRIGGER USER")
            self.su.execute(
                "UPDATE rb_documents.documents SET erased=true, tombstoned=true, original_filename=NULL, probe_verdicts=NULL, page_count=NULL, enriched_by=NULL WHERE deployment_id=%s AND ref=%s",
                (self.dep, doc_ref),
            )
            self.su.execute("ALTER TABLE rb_documents.documents ENABLE TRIGGER USER")
            try:
                self.assertEqual(_query_all(), ([], [], 0, [], []))
            finally:
                self.su.execute("ALTER TABLE rb_documents.documents DISABLE TRIGGER USER")
                self.su.execute(
                    "UPDATE rb_documents.documents SET erased=false, tombstoned=false, original_filename='searchable.pdf', probe_verdicts='{}'::jsonb, page_count=1 WHERE deployment_id=%s AND ref=%s",
                    (self.dep, doc_ref),
                )
                self.su.execute("ALTER TABLE rb_documents.documents ENABLE TRIGGER USER")



if __name__ == "__main__":
    unittest.main()
