"""Default store N4 on a real PostgreSQL 16: the Governor's native write target (design 8.1 [C6], build row N4).

Skipped unless RB_TEST_PG_DSN names a disposable PostgreSQL 16 + pgvector (tests/support/pg_live.py). The database is
built the operator's way through the registered migrations 0001-0018 and their provisioning; then the REGISTERED
migration 0019_governor (owner ruling E601) is applied by the runner as the migration owner (its ledger row and the
version-19 snapshot check), deployment/target-roles/provision-governor.sql runs as the superuser and the runner
verifies the database. RB_TEST_GOVERNOR_PROPOSAL names another copy of the migration (scripts/
governor_native_mutation_proof.py: one guard removed), which is then applied alone as plain SQL without a ledger
row; the tracked file is never edited. The relay side is the Governor's own test world
(support/governor_fixture.py): a signed lifecycle snapshot applied to the relay's Control, the write assertion, the
HTTP app; only the write target differs.

Proofs:
- propose -> preview -> commit writes ONE note through the store's door: CAS bytes and commitment, head, revision, note
  row, outbox row, the proposal closed and the ledger chained (write-intent before the write, write-commit with it);
  the read-back answers the same bytes; an update is a compare-and-set on the head's version and hash (stale at
  propose and stale at commit are both revision_conflict and write nothing); the stored date is kept;
- the own-note rule, by the note row's owner; the INTERSECTION rule and the target rule as on the kf target;
- E438(4): the shared area's writers are the RELAY snapshot's shared_writers; the store's lifecycle is never read;
- S2: 100 commits of one proposal write once and all answer the same result; crash/replay: a store outage after the
  write-intent leaves the proposal open and the retry writes once; a restart answers proposal_expired and writes
  nothing; a repeated commit re-verifies the stored note;
- erasure: an update of an erased note is refused at propose; a commit racing an erasure is refused by the store's
  guards (0018 erased_head_guard 23514 first) and writes nothing; the erased note's old proposal is commit_unverified;
- parity rows: egress_blocked (private markers, not for personal notes), daily_cap (daily relay cap), project_unmapped
  and an inactive store compartment (target_not_writable), not_found (revision_conflict);
- two logins: a write file holding the read login, or the reverse, is unavailable (session user checked);
- the state tables: identity immutable, status forward only, the ledger append-only, least privilege.
"""
import concurrent.futures
import contextlib
import hashlib
import json
import os
import secrets
import shutil
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from types import MappingProxyType

from support import pg_live
from support import governor_fixture as gf

DSN = pg_live.dsn()
ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0019_governor.sql"
PROVISION = ROOT / "deployment" / "target-roles" / "provision-governor.sql"
PROPOSAL_ENV = "RB_TEST_GOVERNOR_PROPOSAL"
MIGRATION_0024 = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0024_governor_basis_kind.sql"
BASIS_MUTANT_ENV = "RB_TEST_0024_MUTANT"
GOVERNOR, READER = "relaybrain_governor", "relaybrain_governor_reader"
RETENTION = {"backup_retention_days": 14, "wal_archive_retention_days": None}
X = "00000000-0000-4000-8000-000000000106"       # a project both A and B may write
U = "00000000-0000-4000-8000-000000000107"       # a project the relay knows and the store does not
MARKER = "zz-private-marker-zz"


def sqlstate(error):
    return getattr(error, "sqlstate", None)


class GovernorDatabase(pg_live.OperatorDatabase):
    """The operator's build of the registered migrations through 0018, then 0019_governor and its provisioning."""

    # The build stops before 0019, so provision-governor.sql (which needs rb_governor) and provision-neighbourhood.sql
    # (which needs 0020, applied by the same runner run) run here, after the migrations.
    PROVISIONING = tuple(n for n in pg_live.STORE_PROVISIONING
                         if n not in ("provision-governor.sql", "provision-neighbourhood.sql", "provision-cutover.sql", "provision-native-notes-stats.sql") + pg_live.DOCUMENTS_PROVISIONING)

    def __init__(self, prefix, documents=True):
        """`documents=False` builds the installed base BEFORE 0022_documents: the runner stops at 20 (an explicit
        target: with 0021 registered nothing is reserved, so nothing holds it there), so neither rb_documents nor
        provision-documents.sql exists (RB batch 2 leftover L1)."""
        from relaybrain.foundation.postgres import migration_runner, migrations
        full = migrations.REGISTRY
        migrations.REGISTRY = MappingProxyType({v: e for v, e in full.items() if v <= 18})
        try:
            super().__init__(prefix)
        finally:
            migrations.REGISTRY = full
        owner = "relaybrain_migration_owner"
        try:
            mutant = os.environ.get(PROPOSAL_ENV)
            basis_mutant = os.environ.get(BASIS_MUTANT_ENV)
            self.via_runner = not mutant
            if self.via_runner:       # the registered path: the runner, the ledger row, the version-19 snapshot check
                self.upgraded = pg_live.upgrade_past_provisioned(
                    self,
                    lambda: self.login(owner),
                    target=(23 if basis_mutant else None) if documents else 20,
                    past_reserved=documents,
                )
            else:                     # a mutant of one guard: its bytes are not the registered ones, so the runner would refuse it
                with pg_live.login_retry(lambda: self.login(owner, autocommit=True)) as connection:
                    connection.execute(Path(mutant).read_text("utf-8"))
            with self.connect(autocommit=True) as connection:
                connection.execute(PROVISION.read_text("utf-8"))
            if self.via_runner:       # the runner applied 0020-0023 after 0019: their provisioning too
                self.superuser_script("provision-neighbourhood.sql")
                if documents:
                    for name in pg_live.DOCUMENTS_PROVISIONING + (() if basis_mutant else ("provision-cutover.sql", "provision-native-notes-stats.sql")):
                        self.superuser_script(name)
            if self.via_runner:
                with pg_live.login_retry(lambda: self.login(owner)) as connection:
                    self.verified = migration_runner.Runner(connection).verify()
            # E854: 0024_governor_basis_kind (registered as 24, P-2718). On the registered path the runner applied it
            # above, with its ledger row. A build that stops below 24 (documents=False at 20; RB_TEST_0024_MUTANT at 23,
            # applying that mutant copy instead; a 0019 mutant, which has no runner run) gets it here as plain SQL from
            # the migration owner, without a ledger row. The wheel's native target needs its column.
            if not (self.via_runner and documents and not basis_mutant):
                with pg_live.login_retry(lambda: self.login(owner, autocommit=True)) as connection:
                    connection.execute(Path(basis_mutant or MIGRATION_0024).read_text("utf-8"))
            for role in (GOVERNOR, READER):
                self.passwords[role] = secrets.token_hex(16)
                self._password(self.psycopg.sql, role)
        except BaseException:
            self.drop()
            raise


@unittest.skipUnless(DSN, "disposable PostgreSQL with pgvector only (set RB_TEST_PG_DSN)")
class NativeTargetLive(gf.GovernorWorld, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from relaybrain.foundation.postgres import erasure
        cls.psycopg, cls.erasure = psycopg, erasure
        cls.store_dir = tempfile.mkdtemp(prefix="rb-n4-")
        cls.cas_root = Path(cls.store_dir) / "cas"
        cls.cas_root.mkdir()
        cls.db = cls.make_database()
        cls.handles = []
        try:
            cls.su = cls.db.connect(autocommit=True)
            cls.handles.append(cls.su)
            cls.dep = str(uuid.uuid4())
            with cls.su.transaction():
                cls.su.execute("INSERT INTO rb_authority.deployments(id,issuer,audience,authority_generation,mapping_epoch,acl_epoch,"
                               "authority_expires_at,denied) VALUES(%s,'synthetic-issuer','synthetic-audience',0,0,0,"
                               "clock_timestamp()+interval '1 day',true)", (cls.dep,))
                cls.su.execute("INSERT INTO rb_authority.lifecycle_checkpoints(deployment_id) VALUES(%s)", (cls.dep,))
            cls.store_cids = {}
            for kind, stable in [("personal", a) for a in (gf.A, gf.B, gf.C)] + [("project", p) for p in (gf.P, gf.Q, gf.R, gf.S, gf.G, X)]:
                cid = str(uuid.uuid4())
                cls.su.execute("INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state) VALUES(%s,%s,%s,%s,%s,'active')",
                               (cid, cls.dep, kind, stable, "store " + stable[-3:]))
                cls.store_cids[(kind, stable)] = cid
            cls.files = {}
            for role in (GOVERNOR, READER):
                path = Path(cls.store_dir) / (role + ".conninfo")
                path.write_text(cls.db.login_conninfo(role))
                path.chmod(0o600)
                cls.files[role] = str(path)
            cls.owner = pg_live.login_retry(lambda: cls.db.login("relaybrain_migration_owner", autocommit=True))
            cls.handles.append(cls.owner)
            cls.eraser_login = cls.db.login("relaybrain_erasure", autocommit=True)
            cls.handles.append(cls.eraser_login)
        except BaseException:
            cls.cleanup()
            raise

    @classmethod
    def make_database(cls):
        return GovernorDatabase("rb_n4_")

    @classmethod
    def cleanup(cls):
        for handle in cls.handles:
            handle.close()
        cls.db.drop()
        shutil.rmtree(cls.store_dir, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    # ---- the world: the relay side of the fixture, the native target ------------------------------------------------
    def projects(self):
        g = lambda subject, op: {"subject_type": "user", "subject_id": subject, "operation": op, "consent_ref": "test"}
        return super().projects() + [
            {"id": X, "label": "Project X", "active": True, "grants": [g(gf.A, "read"), g(gf.A, "write"), g(gf.B, "read"), g(gf.B, "write")]},
            {"id": U, "label": "Project U", "active": True, "grants": [g(gf.A, "read"), g(gf.A, "write")]}]

    def native_settings(self, **changes):
        settings = {"write_conninfo_file": self.files[GOVERNOR], "read_conninfo_file": self.files[READER],
                    "deployment_id": self.dep, "cas_root": str(self.cas_root), "private_markers": [MARKER]}
        settings.update(changes)
        return settings

    def make_governor(self, native=None, **settings):
        return gf.Governor(self.c, self.g, self.s, self.driver, {"target": "native", "native": native or self.native_settings(),
                                                                 **settings})

    def swap(self, **settings):
        """Rebuild the app around a new Governor (a restart: no bytes cached)."""
        self.client.__exit__(None, None, None)
        self.gov = self.make_governor(**settings)
        self.client = gf.TestClient(gf.application(self.s, self.gov))
        self.client.__enter__()

    def propose(self, status=None, **kw):
        """The fixture's propose; the HTTP status is checked by the answer's code here (refusals are expected)."""
        return super().propose(status=status, **kw)

    def head(self, ref):
        return self.su.execute("SELECT compartment_id::text, content_sha256, publication_version, tombstoned, kind, category, title"
                               " FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s", (self.dep, ref)).fetchone()

    def counts(self, ref):
        q = lambda sql: self.su.execute(sql, (self.dep, ref)).fetchone()[0]
        return {"heads": q("SELECT count(*) FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s"),
                "revisions": q("SELECT count(*) FROM rb_content.revisions WHERE deployment_id=%s AND ref=%s"),
                "notes": q("SELECT count(*) FROM rb_notes.notes WHERE deployment_id=%s AND ref=%s")}

    def ledger(self):
        return self.su.execute("SELECT seq, body, prev_hash, hash FROM rb_governor.ledger WHERE deployment_id=%s ORDER BY seq",
                               (self.dep,)).fetchall()

    def capture(self, task=gf.P, **fields):
        p = self.propose(task=task, **fields)
        return p, self.commit(p)

    def update_fields(self, committed, compartment, **fields):
        return {"revision_of": {"ref": committed["ref"], "compartment": compartment},
                "expected_revision": committed["sha256"], **fields}

    def as_governor(self, statement, params):
        """One statement as relaybrain_governor (the superuser takes the role), committed."""
        with self.su.transaction():
            self.su.execute("SET LOCAL ROLE " + GOVERNOR)
            self.su.execute(statement, params)

    def retire(self, ref):
        """The retire D-2 builds (a tombstoned version through the door), so the erasure path can run."""
        h = self.head(ref)
        with self.su.transaction():
            self.su.execute("SET LOCAL ROLE " + GOVERNOR)
            self.su.execute("UPDATE rb_publication.heads SET tombstoned=true,publication_version=publication_version+1"
                            " WHERE deployment_id=%s AND ref=%s", (self.dep, ref))
            self.su.execute("UPDATE rb_notes.notes SET tombstoned=true,updated_at=clock_timestamp() WHERE deployment_id=%s AND ref=%s",
                            (self.dep, ref))
            self.su.execute("INSERT INTO rb_content.revisions(deployment_id,id,ref,publication_version,content_sha256)"
                            " VALUES(%s,%s,%s,%s,%s)", (self.dep, str(uuid.uuid4()), ref, h[2] + 1, h[1]))

    def eraser(self):
        return self.erasure.Eraser(self.eraser_login, self.owner, str(self.cas_root), RETENTION)

    # ---- the write ------------------------------------------------------------------------------------------------------
    def test_the_runner_applied_the_registered_0019_and_verifies_the_database_that_carries_it(self):
        from relaybrain.foundation.postgres import migrations
        self.assertEqual(migrations.REGISTRY[19][0], "0019_governor.sql")
        self.assertEqual(self.su.execute("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='rb_governor'").fetchone()[0],
                         "relaybrain_migration_owner")
        ledger = self.su.execute("SELECT count(*) FROM rb_migrations.applied WHERE version=19 AND filename='0019_governor.sql'").fetchone()[0]
        if not self.db.via_runner:
            self.assertEqual(ledger, 0)     # a mutant is applied as plain SQL and has no ledger row
            return
        self.assertEqual(ledger, 1)
        top = 23 if os.environ.get(BASIS_MUTANT_ENV) else 40     # a 0024 mutant stops the runner at 23 (plain SQL above it)
        self.assertEqual((self.db.upgraded["applied"], self.db.upgraded["previous"], self.db.upgraded["version"]),
                         (["0019_governor.sql", "0020_note_neighbourhood.sql", "0021_proposal_byte_length.sql", "0022_documents.sql",
                           "0023_documents_ingest_door.sql", "0024_governor_basis_kind.sql",
                           "0025_lifecycle_schema_v2_group_spaces.sql", "0026_group_and_public_compartments.sql", "0027_pg_cutover_parity_and_audit_archive.sql", "0028_codemap_foundations.sql", "0029_native_notes_and_stats.sql", "0030_provider_kinds_and_digestion_settings.sql", "0031_erasure_extension_and_quotas.sql", "0032_large_media.sql", "0033_vault_import_map.sql", "0034_import_owner_only.sql", "0035_overview_stats_v3.sql", "0036_graph_cluster_paging.sql", "0037_codemap_erasure_registry.sql", "0038_e1516_ocr_vision_settings.sql", "0039_notes_connectivity_list.sql", "0040_vector_search_hnsw_stability.sql"][:top - 18], 18, top))
        self.assertEqual(self.db.verified, {"version": top, "verified": True})

    def test_propose_preview_commit_writes_one_note_through_the_door_and_reads_it_back(self):
        before = len(self.ledger())
        p = self.propose(task=gf.P, tags=["n4"])
        self.assertEqual(p["status"], "proposed")
        self.assertEqual(p["target"]["compartment"]["id"], self.cid("project", gf.P))
        self.assertEqual(self.preview(p["proposal_id"])["preview_digest"], p["preview_digest"])
        raw = gf.base64.b64decode(p["content_base64"])
        self.assertIn(b"captured-by: relaybrain/" + gf.A.encode(), raw)
        self.assertIn(b"relayhall_project: " + gf.P.encode(), raw)
        c = self.commit(p)
        self.assertEqual(c["status"], "committed")
        self.assertRegex(c["ref"], r"^note/[0-9a-f]{32}$")
        self.assertEqual(c["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(c["compartment"]["id"], self.cid("project", gf.P))
        head = self.head(c["ref"])
        self.assertEqual(head[:6], (self.store_cids[("project", gf.P)], c["sha256"], 1, False, "docs", "relaybrain:note-note"))
        self.assertEqual(self.counts(c["ref"]), {"heads": 1, "revisions": 1, "notes": 1})
        self.assertEqual(self.gov.native.cas.cas_path(c["sha256"]).read_bytes(), raw)
        row = self.su.execute("SELECT owner_account, captured_by, authority, project_id, task_id FROM rb_notes.notes"
                              " WHERE deployment_id=%s AND ref=%s", (self.dep, c["ref"])).fetchone()
        self.assertEqual(row, (gf.A, "relaybrain/" + gf.A, "agent-derived", gf.P, gf.TASK))
        self.assertGreaterEqual(self.su.execute("SELECT count(*) FROM rb_jobs.outbox WHERE effect_kind='notes/index'").fetchone()[0], 1)
        status = self.su.execute("SELECT status, result_json FROM rb_governor.proposals WHERE deployment_id=%s AND id=%s",
                                 (self.dep, p["proposal_id"])).fetchone()
        self.assertEqual(status, ("committed", c))
        events = self.ledger()[before:]
        phases = [(e[1]["op"], e[1]["phase"], e[1]["decision"]) for e in events]
        self.assertEqual(phases, [("propose", "decision", "allow"), ("preview", "decision", "allow"),
                                  ("commit", "write-intent", "allow"), ("commit", "write-commit", "allow")])
        chain = self.ledger()
        for prev, cur in zip(chain, chain[1:]):
            self.assertEqual(cur[2], prev[3])
        recomputed = self.su.execute("SELECT bool_and(hash=encode(sha256(convert_to(prev_hash||body::text,'UTF8')),'hex'))"
                                     " FROM rb_governor.ledger WHERE deployment_id=%s", (self.dep,)).fetchone()[0]
        self.assertTrue(recomputed)
        # Proposal metadata only: the rendered body is in no rb_governor row.
        dump = json.dumps(self.su.execute("SELECT to_jsonb(p) FROM rb_governor.proposals p WHERE id=%s", (p["proposal_id"],)).fetchone()[0])
        self.assertNotIn("A durable decision", dump)

    def test_an_update_is_a_compare_and_set_and_keeps_the_stored_date(self):
        _p, first = self.capture()
        comp = self.cid("project", gf.P)
        stale = self.propose(task=gf.P, **self.update_fields(first, comp, expected_revision="0" * 64))
        self.assertEqual(stale, {"protocol_version": 1, "status": "refused", "code": "revision_conflict"})
        u1 = self.propose(task=gf.P, content="Second body.", **self.update_fields(first, comp))
        u2 = self.propose(task=gf.P, content="Third body.", **self.update_fields(first, comp))
        date = [ln for ln in gf.base64.b64decode(u1["content_base64"]).decode().split("\n") if ln.startswith("date: ")]
        stored = [ln for ln in self.gov.native.cas.cas_path(first["sha256"]).read_text().split("\n") if ln.startswith("date: ")]
        self.assertEqual(date, stored)
        c1 = self.commit(u1)
        self.assertEqual(c1["ref"], first["ref"])
        self.assertEqual(self.head(first["ref"])[1:3], (c1["sha256"], 2))
        # u2 read version 1: the head moved, so the commit's compare-and-set refuses it and writes nothing.
        self.assertEqual(self.commit(u2, status=409)["code"], "revision_conflict")
        self.assertEqual(self.head(first["ref"])[1:3], (c1["sha256"], 2))
        self.assertEqual(self.counts(first["ref"]), {"heads": 1, "revisions": 2, "notes": 1})

    def test_an_update_names_the_stored_notes_compartment(self):
        _p, first = self.capture(task=X)
        wrong = self.propose(task=X, content="Moved?", **self.update_fields(first, self.cid("project", gf.Q)))
        self.assertEqual(wrong["code"], "target_not_writable")

    def test_a_note_rendered_without_its_stamps_is_refused(self):
        import relaybrain.governor_native as native
        real = native.render
        native.render = lambda **kw: real(**kw).replace("owner: " + gf.A + "\n", "")
        try:
            self.assertEqual(self.propose(task=gf.P)["code"], "internal_error")
        finally:
            native.render = real

    def test_a_retired_note_no_longer_reads_back_as_committed(self):
        p, c = self.capture()
        self.retire(c["ref"])
        self.assertEqual(self.commit(p, status=502)["code"], "commit_unverified")

    def test_an_update_of_an_unknown_note_is_a_revision_conflict(self):
        r = self.propose(task=gf.P, revision_of={"ref": "note/" + "0" * 32, "compartment": self.cid("project", gf.P)},
                         expected_revision="1" * 64)
        self.assertEqual(r["code"], "revision_conflict")

    def test_only_the_owner_updates_a_note(self):
        _p, first = self.capture(task=X)
        comp = self.cid("project", X)
        r = self.propose(sub="sub-B", task=X, content="Not mine.", **self.update_fields(first, comp))
        self.assertEqual(r["code"], "not_own_note")
        # The store's own owner column decides even where the stamps say otherwise.
        ref = "note/" + secrets.token_hex(16)
        body = gf.relay_render(title="Forged", date="2026-01-01T00:00:00Z", updated="2026-01-01T00:00:00Z", note_type="note",
                               tags=[], visibility="project", account=gf.B, project=X, task=None, body="forged").encode()
        digest = hashlib.sha256(body).hexdigest()
        p_cas = self.gov.native.cas.cas_path(digest)
        p_cas.parent.mkdir(parents=True, exist_ok=True)
        p_cas.write_bytes(body)
        with self.su.transaction():
            self.su.execute("SET LOCAL ROLE " + GOVERNOR)
            self.su.execute("INSERT INTO rb_content.objects(digest,byte_length,media_type) VALUES(%s,%s,'text/markdown') ON CONFLICT DO NOTHING",
                            (digest, len(body)))
            self.su.execute("INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,"
                            "publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,'Forged','docs','relaybrain:note-note',1,false)",
                            (self.dep, ref, self.store_cids[("project", X)], digest, len(body)))
            self.su.execute("INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,authority,tombstoned)"
                            " VALUES(%s,%s,%s,'note',%s,%s,'agent-derived',false)", (self.dep, ref, self.store_cids[("project", X)], gf.A, "relaybrain/" + gf.B))
            self.su.execute("INSERT INTO rb_content.revisions(deployment_id,id,ref,publication_version,content_sha256) VALUES(%s,%s,%s,1,%s)",
                            (self.dep, str(uuid.uuid4()), ref, digest))
        r = self.propose(sub="sub-B", task=X, content="Mine by stamp only.",
                         revision_of={"ref": ref, "compartment": comp}, expected_revision=digest)
        self.assertEqual(r["code"], "not_own_note")

    def test_the_target_and_audience_rules_are_the_relay_rules(self):
        self.assertEqual(self.propose(task=gf.R)["code"], "target_not_writable")        # read grant only
        # C.6 row 4 as amended by E854: a project in W without a Task is the project-write basis; row 4b: with a declared
        # private basis it is audience_exceeds_basis
        row4 = self.propose(task=None, target={"kind": "compartment", "id": self.cid("project", gf.P)})
        self.assertEqual((row4["status"], row4["audience"]["basis"]["kind"]), ("proposed", "project_write"))
        _pp, private = self.capture(task=None, title="Private basis")
        self.assertEqual(self.propose(task=None, target={"kind": "compartment", "id": self.cid("project", gf.P)},
                                      basis=[{"ref": private["ref"], "compartment": self.cid("personal", gf.A)}])["code"],
                         "audience_exceeds_basis")
        personal = self.propose(task=None)
        self.assertEqual(personal["target"]["compartment"]["id"], self.cid("personal", gf.A))
        c = self.commit(personal)
        self.assertEqual(self.head(c["ref"])[0], self.store_cids[("personal", gf.A)])
        other = self.propose(sub="sub-B", task=None, target={"kind": "compartment", "id": self.cid("personal", gf.A)})
        self.assertEqual(other["code"], "target_not_writable")

    def test_a_basis_note_must_be_readable_in_its_declared_compartment(self):
        _p, first = self.capture()
        ok = self.propose(task=gf.P, basis=[{"ref": first["ref"], "compartment": self.cid("project", gf.P)}])
        self.assertEqual(ok["status"], "proposed")
        wrong = self.propose(task=gf.P, basis=[{"ref": first["ref"], "compartment": self.cid("project", gf.Q)}])
        self.assertEqual(wrong["code"], "basis_unreadable")
        unknown = self.propose(task=gf.P, basis=[{"ref": "note/" + "f" * 32, "compartment": self.cid("project", gf.P)}])
        self.assertEqual(unknown["code"], "basis_unreadable")

    # ---- E438(4): the writer list is the relay's ----------------------------------------------------------------------
    def test_shared_writers_come_from_the_relay_lifecycle_store(self):
        shared = self.gov.shared_cid
        self.snapshot(shared_writers=[{"scope": "organisation", "accounts": [gf.A]}])
        p = self.propose(task=None, target={"kind": "compartment", "id": shared})
        self.assertEqual(p["status"], "proposed")
        c = self.commit(p)
        rb_shared = self.su.execute("SELECT id::text FROM rb_authority.compartments WHERE deployment_id=%s AND kind='base'"
                                    " AND stable_id='rb:shared'", (self.dep,)).fetchone()[0]
        self.assertEqual(self.head(c["ref"])[0], rb_shared)
        # The relay's next snapshot drops A: the very next propose is refused, with the store unchanged.
        self.snapshot(shared_writers=[{"scope": "organisation", "accounts": [gf.B]}])
        self.assertEqual(self.propose(task=None, target={"kind": "compartment", "id": shared})["code"], "target_not_writable")
        self.assertEqual(self.propose(sub="sub-B", task=None, target={"kind": "compartment", "id": shared})["status"], "proposed")
        # The store's lifecycle record never carries the 14th key, and the Governor's logins cannot read it.
        cols = {r[0] for r in self.su.execute("SELECT column_name FROM information_schema.columns WHERE table_schema='rb_authority'").fetchall()}
        self.assertNotIn("shared_writers", cols)
        for role in (GOVERNOR, READER):
            readable = self.su.execute("SELECT count(*) FROM information_schema.role_table_grants WHERE grantee=%s"
                                       " AND table_schema IN ('rb_authority','rb_lifecycle')", (role,)).fetchone()[0]
            self.assertEqual(readable, 0, role)

    # ---- S2: duplicates, crash, replay, restart ------------------------------------------------------------------------
    def test_one_hundred_commits_of_one_proposal_write_once(self):
        p = self.propose(task=gf.P)
        body = lambda: {"protocol_version": 1, "assertion": self.wa("commit"), "proposal_id": p["proposal_id"],
                        "preview_digest": p["preview_digest"], "expected_revision": "absent"}
        bodies = [body() for _ in range(100)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            answers = list(pool.map(lambda b: self.gov.handle("commit", b), bodies))
        results = {json.dumps(a[1], sort_keys=True) for a in answers}
        self.assertEqual([a[0] for a in answers], [200] * 100, results)
        self.assertEqual(len(results), 1)
        ref = json.loads(results.pop())["ref"]
        self.assertEqual(self.counts(ref), {"heads": 1, "revisions": 1, "notes": 1})
        writes = [e for e in self.ledger() if e[1]["proposal_id"] == p["proposal_id"] and e[1]["phase"] == "write-commit"]
        self.assertEqual(len(writes), 1)

    def test_a_commit_that_read_the_proposal_open_answers_the_write_another_commit_made(self):
        # Deterministic form of the race the 100 duplicates can hit: this commit loaded the proposal while it was open,
        # and the other commit wrote it and dropped the bytes before this one reached the store.
        p = self.propose(task=gf.P)
        stale = self.gov.state.load(p["proposal_id"])
        first = self.commit(p)
        real, calls = self.gov.state.load, []

        def load(pid):
            calls.append(pid)
            return dict(stale) if len(calls) == 1 else real(pid)
        self.gov.state.load = load
        try:
            again = self.commit(p)
        finally:
            self.gov.state.load = real
        self.assertEqual(again, first)
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.counts(first["ref"]), {"heads": 1, "revisions": 1, "notes": 1})

    def test_a_store_outage_after_the_intent_leaves_the_proposal_open_and_the_retry_writes_once(self):
        from relaybrain.control import StoreUnavailable
        p = self.propose(task=gf.P)
        real = self.gov.native.writer
        store = self.gov.native
        real_write = store.write_note

        def down_at_the_write(*args, **kwargs):
            store.writer = lambda: (_ for _ in ()).throw(StoreUnavailable())   # the store drops here
            try:
                return real_write(*args, **kwargs)
            finally:
                store.writer = real
        store.write_note = down_at_the_write
        try:
            first = self.commit(p, status=503)
        finally:
            store.write_note = real_write
        intents = [e for e in self.ledger() if e[1]["proposal_id"] == p["proposal_id"] and e[1]["phase"] == "write-intent"]
        self.assertEqual(len(intents), 1)
        self.assertEqual(first["code"], "unavailable")
        self.assertEqual(self.su.execute("SELECT status FROM rb_governor.proposals WHERE id=%s", (p["proposal_id"],)).fetchone()[0], "open")
        again = self.commit(p)
        self.assertEqual(again["status"], "committed")
        self.assertEqual(self.counts(again["ref"]), {"heads": 1, "revisions": 1, "notes": 1})
        self.assertEqual(self.commit(p), again)        # C.8 step 8, re-verified

    def test_a_restart_answers_proposal_expired_and_writes_nothing(self):
        p = self.propose(task=gf.P)
        self.swap()
        self.assertEqual(self.preview(p["proposal_id"], status=410)["code"], "proposal_expired")
        self.assertEqual(self.commit(p, status=410)["code"], "proposal_expired")
        ref = self.su.execute("SELECT ref FROM rb_governor.proposals WHERE id=%s", (p["proposal_id"],)).fetchone()[0]
        self.assertIsNone(self.head(ref))

    def test_a_repeated_commit_re_verifies_the_stored_note(self):
        p, c = self.capture()
        path = self.gov.native.cas.cas_path(c["sha256"])
        path.chmod(0o644)
        path.write_bytes(b"tampered")
        try:
            r = self.commit(p, status=502)
            self.assertEqual((r["code"], r["ref"]), ("commit_unverified", c["ref"]))
        finally:
            path.unlink()

    def test_a_failed_read_back_is_commit_unverified_and_the_write_stands(self):
        p = self.propose(task=gf.P)
        real = self.gov.native.blob
        self.gov.native.blob = lambda digest: b"not the note"
        try:
            r = self.commit(p, status=502)
        finally:
            self.gov.native.blob = real
        self.assertEqual(r["code"], "commit_unverified")
        self.assertEqual(r["compartment"]["id"], self.cid("project", gf.P))
        self.assertEqual(self.counts(r["ref"]), {"heads": 1, "revisions": 1, "notes": 1})
        self.assertEqual(self.su.execute("SELECT status FROM rb_governor.proposals WHERE id=%s", (p["proposal_id"],)).fetchone()[0], "unverified")
        self.assertEqual(self.commit(p, status=410)["code"], "proposal_expired")

    def test_a_ref_collision_on_capture_is_a_revision_conflict(self):
        ref = "note/" + secrets.token_hex(16)
        import relaybrain.governor as governor
        real = governor.new_note_ref
        governor.new_note_ref = lambda: ref
        try:
            a, b = self.propose(task=gf.P), self.propose(task=gf.P, content="Other body.")
        finally:
            governor.new_note_ref = real
        self.assertEqual(self.commit(a)["ref"], ref)
        self.assertEqual(self.commit(b, status=409)["code"], "revision_conflict")
        self.assertEqual(self.counts(ref), {"heads": 1, "revisions": 1, "notes": 1})

    # ---- the daily caps under concurrency (review round 1, B1) ------------------------------------------------------
    def concurrent_commits(self, n, sub="sub-A", **settings):
        """n distinct proposals committed at once. The CAS write inside the commit transaction is slowed, so without a
        serialising lock every commit would count the day's commits before any of them commits."""
        self.su.execute("UPDATE rb_governor.proposals SET status='refused' WHERE status='open'")   # older tests' leftovers
        self.swap(request_deadline_seconds=30, **settings)
        props = [self.propose(sub=sub, task=X, content="Concurrent %d %s" % (i, uuid.uuid4().hex)) for i in range(n)]
        self.assertEqual({p["status"] for p in props}, {"proposed"})
        store = self.gov.native
        real_put = store.cas.put

        def slow_put(*args, **kwargs):
            time.sleep(0.4)
            return real_put(*args, **kwargs)
        store.cas.put = slow_put
        bodies = [{"protocol_version": 1, "assertion": self.wa("commit", sub=sub), "proposal_id": p["proposal_id"],
                   "preview_digest": p["preview_digest"], "expected_revision": "absent"} for p in props]
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=n) as pool:
                answers = list(pool.map(lambda b: self.gov.handle("commit", b), bodies))
        finally:
            store.cas.put = real_put
        return answers

    def committed_today(self, account=None):
        day = int(time.time()) // 86400 * 86400
        sql = "SELECT count(*) FROM rb_governor.proposals WHERE deployment_id=%s AND committed>=%s"
        args = [self.dep, day]
        if account:
            sql, args = sql + " AND account=%s", args + [account]
        return self.su.execute(sql, args).fetchone()[0]

    def test_the_daily_relay_cap_holds_under_concurrent_commits(self):
        cap = self.committed_today() + 3
        answers = self.concurrent_commits(8, native=self.native_settings(daily_commits_total=cap))
        self.assertEqual(sorted(a[0] for a in answers), [200] * 3 + [429] * 5, answers)
        self.assertEqual({a[1]["code"] for a in answers if a[0] == 429}, {"daily_cap"})
        self.assertEqual(self.committed_today(), cap)

    def test_the_per_account_daily_cap_holds_under_concurrent_commits(self):
        cap = self.committed_today(gf.B) + 3
        answers = self.concurrent_commits(8, sub="sub-B", daily_commits_per_account=cap)
        self.assertEqual(sorted(a[0] for a in answers), [200] * 3 + [429] * 5, answers)
        self.assertEqual({a[1]["code"] for a in answers if a[0] == 429}, {"daily_cap"})
        self.assertEqual(self.committed_today(gf.B), cap)

    def test_a_store_compartment_disabled_after_propose_refuses_the_commit(self):
        p = self.propose(task=gf.P)
        cid = self.store_cids[("project", gf.P)]
        self.su.execute("UPDATE rb_authority.compartments SET state='disabled' WHERE id=%s", (cid,))
        try:
            self.assertEqual(self.commit(p, status=403)["code"], "target_not_writable")
        finally:
            self.su.execute("UPDATE rb_authority.compartments SET state='active' WHERE id=%s", (cid,))
        ref = self.su.execute("SELECT ref FROM rb_governor.proposals WHERE id=%s", (p["proposal_id"],)).fetchone()[0]
        self.assertIsNone(self.head(ref))

    def test_a_retired_basis_note_is_unreadable(self):
        _p, c = self.capture()
        self.retire(c["ref"])
        r = self.propose(task=gf.P, basis=[{"ref": c["ref"], "compartment": self.cid("project", gf.P)}])
        self.assertEqual(r["code"], "basis_unreadable")

    def test_the_read_back_checks_the_callers_current_relay_scope(self):
        p = self.propose(task=gf.P)
        store = self.gov.native
        real_write = store.write_note
        projects = [dict(x, grants=[g for g in x["grants"] if not (g["subject_id"] == gf.A and g["operation"] == "read")])
                    if x["id"] == gf.P else x for x in self.projects()]

        def write_then_lose_read(*args, **kwargs):
            outcome = real_write(*args, **kwargs)
            self.snapshot(projects=projects)          # the caller loses read on P between the write and the read-back
            return outcome
        store.write_note = write_then_lose_read
        try:
            r = self.commit(p, status=502)
        finally:
            store.write_note = real_write
        self.assertEqual(r["code"], "commit_unverified")
        self.assertEqual(self.counts(r["ref"]), {"heads": 1, "revisions": 1, "notes": 1})

    # ---- erasure -------------------------------------------------------------------------------------------------------
    def test_an_erased_note_is_never_written_again(self):
        p, c = self.capture()
        comp = self.cid("project", gf.P)
        self.retire(c["ref"])
        retired = self.head(c["ref"])
        racing = self.propose(task=gf.P, content="Racing body.", revision_of={"ref": c["ref"], "compartment": comp},
                              expected_revision=retired[1])
        self.assertEqual(racing["status"], "proposed")         # un-retiring is an ordinary own-note update
        _request, receipt = self.eraser().erase(self.dep, c["ref"])
        self.assertEqual(receipt["ref"], c["ref"])
        # At propose: an erasure was opened for the reference.
        later = self.propose(task=gf.P, content="Later body.", revision_of={"ref": c["ref"], "compartment": comp},
                             expected_revision=self.head(c["ref"])[1])
        self.assertEqual(later["code"], "target_not_writable")
        # A proposal made before the erasure: the erasure's own head version moved the head, so the commit's
        # compare-and-set refuses it before any guard is reached, and it writes nothing (the guard itself:
        # test_the_erased_head_guard_refuses_before_the_note_door).
        version = self.head(c["ref"])[2]
        self.assertGreater(version, retired[2])
        r = self.commit(racing, status=409)
        self.assertEqual(r["code"], "revision_conflict")
        self.assertEqual(self.head(c["ref"])[2], version)
        self.assertEqual(self.su.execute("SELECT status FROM rb_governor.proposals WHERE id=%s", (racing["proposal_id"],)).fetchone()[0],
                         "refused")
        # The erased note's own proposal no longer reads back.
        self.assertEqual(self.commit(p, status=502)["code"], "commit_unverified")

    def test_the_erased_head_guard_refuses_before_the_note_door(self):
        p, c = self.capture()
        self.retire(c["ref"])
        self.eraser().erase(self.dep, c["ref"])
        with self.assertRaises(self.psycopg.Error) as caught:
            self.as_governor("UPDATE rb_publication.heads SET title='x',publication_version=publication_version+1"
                             " WHERE deployment_id=%s AND ref=%s", (self.dep, c["ref"]))
        self.assertEqual(sqlstate(caught.exception), "23514")

    def test_a_commit_while_an_erasure_is_open_is_refused(self):
        p, c = self.capture()
        comp = self.cid("project", gf.P)
        self.retire(c["ref"])
        retired = self.head(c["ref"])
        racing = self.propose(task=gf.P, content="While open.", revision_of={"ref": c["ref"], "compartment": comp},
                              expected_revision=retired[1])
        self.assertEqual(racing["status"], "proposed")
        request, _plan = self.eraser().open(self.dep, c["ref"])
        try:
            # The head still matches the proposal: only the store's guard (0014 head_guard, 55006) stands in the way.
            self.assertEqual(self.commit(racing, status=403)["code"], "target_not_writable")
            self.assertEqual(self.head(c["ref"]), retired)
        finally:
            self.eraser().run(self.dep, request)

    # ---- parity rows ---------------------------------------------------------------------------------------------------
    def test_parity_egress_blocked_at_commit_except_for_personal_notes(self):
        p = self.propose(task=gf.P, content="Carries " + MARKER.upper() + " inside.")
        self.assertEqual(p["status"], "proposed")
        self.assertEqual(self.commit(p, status=403)["code"], "egress_blocked")
        ref = self.su.execute("SELECT ref FROM rb_governor.proposals WHERE id=%s", (p["proposal_id"],)).fetchone()[0]
        self.assertIsNone(self.head(ref))
        mine = self.propose(task=None, content="Carries " + MARKER + " privately.")
        self.assertEqual(self.commit(mine)["status"], "committed")

    # ---- RB batch 2 leftover L1: the daily count and a store without (readable) documents --------------------------
    def committed_proposals(self):
        return self.su.execute("SELECT count(*) FROM rb_governor.proposals WHERE deployment_id=%s AND status='committed'",
                               (self.dep,)).fetchone()[0]

    def test_l1_a_documents_table_the_governor_cannot_read_fails_the_commit_closed(self):
        """0022 applied but provision-documents.sql not run yet (42501), or any other failure of the documents count:
        the commit is refused `unavailable` and writes nothing (fail closed, RB-11 C.8 step 4)."""
        p = self.propose(task=gf.P)
        self.assertEqual(p["status"], "proposed")
        before = self.committed_proposals()
        self.su.execute("REVOKE SELECT ON TABLE rb_documents.documents FROM " + GOVERNOR)
        try:
            with self.assertRaises(self.psycopg.Error) as caught:
                self.as_governor("SELECT count(*) FROM rb_documents.documents", ())
            self.assertEqual(caught.exception.sqlstate, "42501")
            self.assertEqual(self.commit(p, status=503)["code"], "unavailable")
            self.assertEqual(self.committed_proposals(), before)
            ref = self.su.execute("SELECT ref FROM rb_governor.proposals WHERE id=%s", (p["proposal_id"],)).fetchone()[0]
            self.assertIsNone(self.head(ref))
        finally:
            self.su.execute("GRANT SELECT ON TABLE rb_documents.documents TO " + GOVERNOR)

    def test_parity_daily_relay_cap(self):
        self.swap(native=self.native_settings(daily_commits_total=1))
        day = int(time.time()) // 86400 * 86400
        already = self.su.execute("SELECT count(*) FROM rb_governor.proposals WHERE deployment_id=%s AND committed>=%s",
                                  (self.dep, day)).fetchone()[0]
        p = self.propose(task=gf.P)
        if already == 0:
            self.assertEqual(self.commit(p)["status"], "committed")
            p = self.propose(task=gf.P)
        self.assertEqual(self.commit(p, status=429)["code"], "daily_cap")

    def test_parity_project_unmapped_and_an_inactive_store_compartment(self):
        self.assertEqual(self.propose(task=U)["code"], "target_not_writable")
        self.assertEqual(self.propose(task=gf.P)["status"], "proposed")
        cid = self.store_cids[("project", gf.P)]
        self.su.execute("UPDATE rb_authority.compartments SET state='disabled' WHERE id=%s", (cid,))
        try:
            self.assertEqual(self.propose(task=gf.P)["code"], "target_not_writable")
        finally:
            self.su.execute("UPDATE rb_authority.compartments SET state='active' WHERE id=%s", (cid,))

    def test_a_replayed_write_assertion_is_refused(self):
        assertion = self.wa("propose", task=gf.P)
        self.assertEqual(self.propose(task=gf.P, assertion=assertion)["status"], "proposed")
        self.assertEqual(self.propose(task=gf.P, assertion=assertion, status=403)["code"], "assertion_invalid")

    def test_the_open_ceiling_is_unchanged(self):
        self.swap(open_per_account=2)
        self.propose(task=gf.P)
        self.propose(task=gf.P)
        self.assertEqual(self.propose(task=gf.P, status=429)["code"], "daily_cap")

    # ---- two logins ----------------------------------------------------------------------------------------------------
    def test_each_login_file_must_hold_its_own_login(self):
        self.swap(native=self.native_settings(write_conninfo_file=self.files[READER], read_conninfo_file=self.files[GOVERNOR]))
        self.assertEqual(self.propose(task=gf.P, status=503)["code"], "unavailable")
        with self.assertRaises(ValueError):
            self.make_governor(native=self.native_settings(read_conninfo_file=self.files[GOVERNOR]))
        # A read file holding a wider login (the superuser could read every head): the session-user check refuses it,
        # so the read-back fails closed and the written note is commit_unverified, never a `committed` vouched for by
        # the wrong credential.
        wide = Path(self.store_dir) / "wide.conninfo"
        wide.write_text(self.db.dsn)
        self.swap(native=self.native_settings(read_conninfo_file=str(wide)))
        p = self.propose(task=gf.P)
        self.assertEqual(self.commit(p, status=502)["code"], "commit_unverified")

    # ---- the state tables ----------------------------------------------------------------------------------------------
    def test_proposal_identity_is_immutable_status_moves_forward_and_the_ledger_is_append_only(self):
        refused = self.propose(task=gf.P, content="Holds " + MARKER)
        self.assertEqual(self.commit(refused, status=403)["code"], "egress_blocked")
        with self.assertRaises(self.psycopg.Error) as caught:            # refused -> open: the guard alone refuses it
            self.as_governor("UPDATE rb_governor.proposals SET status='open' WHERE id=%s", (refused["proposal_id"],))
        self.assertEqual(sqlstate(caught.exception), "23514")
        self.assertIn("forward only", str(caught.exception))
        p, _c = self.capture()
        pid = p["proposal_id"]
        for statement in ("UPDATE rb_governor.proposals SET status='open' WHERE id=%s",
                          "UPDATE rb_governor.proposals SET digest=repeat('a',64) WHERE id=%s"):
            with self.assertRaises(self.psycopg.Error) as caught:
                self.as_governor(statement, (pid,))
            self.assertEqual(sqlstate(caught.exception), "23514", statement)
        with self.assertRaises(self.psycopg.Error) as caught:
            self.owner.execute("UPDATE rb_governor.proposals SET account='someone' WHERE id=%s", (pid,))
        self.assertEqual(sqlstate(caught.exception), "23514")
        for statement in ("UPDATE rb_governor.ledger SET body=body WHERE deployment_id=%s",
                          "DELETE FROM rb_governor.ledger WHERE deployment_id=%s"):
            with self.assertRaises(self.psycopg.Error) as caught:
                self.owner.execute(statement, (self.dep,))
            self.assertEqual(sqlstate(caught.exception), "23514", statement)
        with self.assertRaises(self.psycopg.Error) as caught:
            self.owner.execute("DELETE FROM rb_governor.proposals WHERE id=%s", (pid,))
        self.assertEqual(sqlstate(caught.exception), "23514")

    def test_least_privilege(self):
        grants = lambda role: sorted(self.su.execute(
            "SELECT table_schema||'.'||table_name||':'||privilege_type FROM information_schema.role_table_grants WHERE grantee=%s"
            " AND table_schema='rb_governor'", (role,)).fetchall())
        doc_grants = (["rb_governor.document_proposals:INSERT", "rb_governor.document_proposals:SELECT",
                       "rb_governor.document_proposals:UPDATE", "rb_governor.kf_proposals:INSERT",
                       "rb_governor.kf_proposals:SELECT"] if self.db.via_runner else [])
        self.assertEqual([g[0] for g in grants(GOVERNOR)], sorted(doc_grants + ["rb_governor.jti:DELETE", "rb_governor.jti:INSERT",
                                                                                "rb_governor.jti:SELECT", "rb_governor.proposals:INSERT",
                                                                                "rb_governor.proposals:SELECT"]))
        cols = sorted(r[0] for r in self.su.execute("SELECT column_name FROM information_schema.column_privileges WHERE grantee=%s"
                                                    " AND table_schema='rb_governor' AND table_name='proposals' AND privilege_type='UPDATE'",
                                                    (GOVERNOR,)).fetchall())
        self.assertEqual(cols, ["committed", "digest", "result_json", "status"])
        if self.db.via_runner:
            kf_cols = sorted(r[0] for r in self.su.execute("SELECT column_name FROM information_schema.column_privileges WHERE grantee=%s"
                                                           " AND table_schema='rb_governor' AND table_name='kf_proposals' AND privilege_type='UPDATE'",
                                                           (GOVERNOR,)).fetchall())
            self.assertEqual(kf_cols, ["committed", "digest", "result_json", "status"])
        self.assertEqual(self.su.execute("SELECT count(*) FROM information_schema.role_table_grants WHERE grantee=%s", (READER,)).fetchone()[0], 0)
        self.assertEqual(self.su.execute("SELECT count(*) FROM information_schema.column_privileges WHERE grantee=%s", (READER,)).fetchone()[0], 0)
        execs = lambda role: sorted(r[0] for r in self.su.execute(
            "SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='rb_governor'"
            " AND has_function_privilege(%s, p.oid, 'EXECUTE')", (role,)).fetchall())
        self.assertEqual(execs(READER), ["note_head"])
        self.assertEqual(execs(GOVERNOR), (["active_compartments", "append_event", "compartment_meta", "ensure_kf_bases", "ledger_state", "store_compartment", "write_scope"] if self.db.via_runner else ["append_event", "store_compartment"]))
        attrs = self.su.execute("SELECT rolsuper, rolcreatedb, rolcreaterole, rolinherit, rolreplication, rolbypassrls, rolcanlogin"
                                " FROM pg_roles WHERE rolname=%s", (READER,)).fetchone()
        self.assertEqual(attrs, (False, False, False, False, False, False, True))
        others = self.su.execute("SELECT count(*) FROM information_schema.role_table_grants WHERE table_schema='rb_governor'"
                                 " AND grantee NOT IN (%s,%s) AND grantee<>(SELECT tableowner FROM pg_tables WHERE schemaname='rb_governor' LIMIT 1)",
                                 (GOVERNOR, READER)).fetchone()[0]
        self.assertEqual(others, 0)

    # ---- D-2: 256 KiB body, via/authority, retire, governed links, nonce ------------------------------------------------
    def test_d2_256_kib_note_body_round_trips_through_the_door(self):
        body_256k = "x" * 262144
        p = self.propose(task=gf.P, content=body_256k)
        self.assertEqual(p["status"], "proposed")
        raw = gf.base64.b64decode(p["content_base64"])
        self.assertGreater(len(raw), 262144)
        c = self.commit(p)
        self.assertEqual(c["status"], "committed")
        self.assertEqual(self.gov.native.cas.cas_path(c["sha256"]).read_bytes(), raw)   # the sharded CAS layout (DD-1)
        byte_len = self.su.execute("SELECT byte_length FROM rb_publication.heads WHERE deployment_id=%s AND ref=%s",
                                   (self.dep, c["ref"])).fetchone()[0]
        self.assertEqual(byte_len, len(raw))
        # E813: the proposal row records the TRUE rendered length too (no clamp to the 0019 bound of 65536).
        recorded = self.su.execute("SELECT byte_length FROM rb_governor.proposals WHERE deployment_id=%s AND id=%s",
                                   (self.dep, p["proposal_id"])).fetchone()[0]
        self.assertEqual(recorded, len(raw))

    def test_d2_via_claim_stamps_authority(self):
        p_sess = self.propose(task=gf.P, assertion=self.wa("propose", task=gf.P, via="session"))
        raw_sess = gf.base64.b64decode(p_sess["content_base64"]).decode()
        self.assertIn("\nauthority: human-authored\n", raw_sess)
        c_sess = self.commit(p_sess)
        auth_sess = self.su.execute("SELECT authority FROM rb_notes.notes WHERE deployment_id=%s AND ref=%s",
                                    (self.dep, c_sess["ref"])).fetchone()[0]
        self.assertEqual(auth_sess, "human-authored")
        for via in ("connector", "agent"):
            p_other = self.propose(task=gf.P, assertion=self.wa("propose", task=gf.P, via=via))
            raw_other = gf.base64.b64decode(p_other["content_base64"]).decode()
            self.assertIn("\nauthority: agent-derived\n", raw_other)

    def test_d2_retire_is_an_own_note_update_that_tombstones_and_keeps_revisions(self):
        comp_p = self.cid("project", gf.P)
        self.assertEqual(self.propose(task=gf.P, retire=True)["code"], "content_invalid")
        _p_t, target_note = self.capture(task=gf.P, title="Target note")
        handle = "sealed-handle-retire-test"
        h_sha = hashlib.sha256(handle.encode()).hexdigest()
        p_src = self.propose(task=gf.P, content=f"Cites [target](rh-handle:{handle}).",
                             links=[{"handle_sha256": h_sha, "ref": target_note["ref"], "compartment": comp_p}])
        c_src = self.commit(p_src)
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_notes.links WHERE deployment_id=%s AND from_ref=%s",
                                         (self.dep, c_src["ref"])).fetchone()[0], 1)
        # Non-owner cannot retire
        self.assertEqual(self.propose(sub="sub-B", task=X, retire=True,
                                      **self.update_fields(c_src, comp_p))["code"], "target_not_writable")
        # Owner retires through the door
        p_ret = self.propose(task=gf.P, content="Retired tombstone.", retire=True,
                             **self.update_fields(c_src, comp_p))
        self.assertEqual(p_ret["status"], "proposed")
        self.assertTrue(p_ret.get("retire"))
        self.assertEqual(p_ret["audience"].get("retire"), "this note will disappear from search and reading")
        raw_ret = gf.base64.b64decode(p_ret["content_base64"]).decode()
        self.assertIn("\ntombstoned: true\n", raw_ret)
        prev_ret = self.preview(p_ret["proposal_id"])
        self.assertTrue(prev_ret.get("retire"))
        self.assertEqual(prev_ret["preview_digest"], p_ret["preview_digest"])
        c_ret = self.commit(p_ret)
        self.assertEqual(c_ret["status"], "committed")
        self.assertEqual(self.commit(p_ret)["status"], "committed")   # idempotent replay of retire commit
        self.assertEqual(self.head(c_src["ref"])[2:4], (2, True))
        note_tomb = self.su.execute("SELECT tombstoned FROM rb_notes.notes WHERE deployment_id=%s AND ref=%s",
                                    (self.dep, c_src["ref"])).fetchone()[0]
        self.assertTrue(note_tomb)
        # No links recorded on the retired version (2)
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_notes.links WHERE deployment_id=%s AND from_ref=%s AND from_version=2",
                                         (self.dep, c_src["ref"])).fetchone()[0], 0)
        # Revisions remain intact (R-i: retire is not a delete)
        self.assertEqual(self.counts(c_src["ref"]), {"heads": 1, "revisions": 2, "notes": 1})
        # Un-retiring is an ordinary own-note update with retire=False
        p_unret = self.propose(task=gf.P, content="Restored note.",
                               revision_of={"ref": c_src["ref"], "compartment": comp_p},
                               expected_revision=c_ret["sha256"])
        c_unret = self.commit(p_unret)
        self.assertEqual(c_unret["status"], "committed")
        self.assertEqual(self.head(c_src["ref"])[2:4], (3, False))

    def test_d2_links_tokens_digest_refusals_and_neighbourhood(self):
        comp_p = self.cid("project", gf.P)
        comp_q = self.cid("project", gf.Q)
        _pq, note_q = self.capture(task=gf.Q, title="Note in Q")
        _pp, note_p = self.capture(task=gf.P, title="Note in P")
        handle_q = "sealed-handle-for-note-q-" + secrets.token_hex(8)
        hq_sha = hashlib.sha256(handle_q.encode()).hexdigest()
        rep_id = "00000000-0000-4000-8000-000000000201"
        rep_sha = "a" * 64
        tsk_id = "00000000-0000-4000-8000-000000000202"
        stm_id = "00000000-0000-4000-8000-000000000203"
        art_sha = "b" * 64
        content = (f"See [Note Q](rh-handle:{handle_q}), [Report](relayhall:report/{rep_id}@{rep_sha}), "
                   f"[Task](relayhall:task/{tsk_id}@stream:{stm_id}), and [Artefact](sha256:{art_sha}).")
        p = self.propose(task=gf.P, content=content,
                         links=[{"handle_sha256": hq_sha, "ref": note_q["ref"], "compartment": comp_q}])
        self.assertEqual(p["status"], "proposed")
        raw = gf.base64.b64decode(p["content_base64"]).decode()
        self.assertNotIn(handle_q, raw)
        self.assertEqual(len(p["links"]), 4)
        for lk in p["links"]:
            self.assertIn(f"]({lk['token']})", raw)
        self.assertEqual([lk["kind"] for lk in p["links"]], ["note", "report", "task", "attachment"])
        self.assertEqual(p["links"][0]["cited_revision"], "1")
        self.assertEqual(p["links"][0]["compartment"]["id"], comp_q)
        self.assertEqual(p["links"][1]["cited_revision"], rep_sha)
        self.assertEqual(p["links"][2]["cited_revision"], stm_id)
        self.assertIsNone(p["links"][3]["cited_revision"])
        c = self.commit(p)
        self.assertEqual(c["status"], "committed")
        rows = self.su.execute("SELECT link_kind, target, cited_revision, anchor_text FROM rb_notes.links"
                               " WHERE deployment_id=%s AND from_ref=%s AND from_version=1 ORDER BY token",
                               (self.dep, c["ref"])).fetchall()
        self.assertEqual(len(rows), 4)
        self.assertEqual({(r[0], r[1], r[2], r[3]) for r in rows},
                         {("note", note_q["ref"], "1", "Note Q"),
                          ("report", rep_id, rep_sha, "Report"),
                          ("task", tsk_id, stm_id, "Task"),
                          ("attachment", art_sha, None, "Artefact")})
        # Audience rule: linking a narrower note (P, readable only by A) into a wider note (Q, readable by A and B) is refused
        handle_p = "sealed-handle-for-note-p"
        hp_sha = hashlib.sha256(handle_p.encode()).hexdigest()
        wider = self.propose(task=gf.Q, content=f"Leak [P](rh-handle:{handle_p}).",
                             links=[{"handle_sha256": hp_sha, "ref": note_p["ref"], "compartment": comp_p}])
        self.assertEqual(wider["code"], "audience_exceeds_basis")
        # Link refusals: unreadable/unknown/wrong compartment, missing/invalid revision, unlisted handle, forged rb:link/
        self.assertEqual(self.propose(task=gf.P, content=f"[X](rh-handle:{handle_q})",
                                      links=[{"handle_sha256": hq_sha, "ref": "note/" + "0" * 32, "compartment": comp_q}])["code"],
                         "link_not_readable")
        self.assertEqual(self.propose(task=gf.P, content=f"[X](rh-handle:{handle_q})",
                                      links=[{"handle_sha256": hq_sha, "ref": note_q["ref"], "compartment": comp_p}])["code"],
                         "link_not_readable")
        self.assertEqual(self.propose(task=gf.P, content=f"[R](relayhall:report/{rep_id})")["code"], "link_revision_required")
        self.assertEqual(self.propose(task=gf.P, content=f"[T](relayhall:task/{tsk_id})")["code"], "link_revision_required")
        self.assertEqual(self.propose(task=gf.P, content=f"[R](relayhall:report/{rep_id}@not-hex)")["code"], "link_revision_invalid")
        self.assertEqual(self.propose(task=gf.P, content=f"[T](relayhall:task/{tsk_id}@bad)")["code"], "link_revision_invalid")
        self.assertEqual(self.propose(task=gf.P, content=f"[X](rh-handle:{handle_q})")["code"], "content_invalid")
        self.assertEqual(self.propose(task=gf.P, content=f"Bare rh-handle:{handle_q} in text")["code"], "content_invalid")
        self.assertEqual(self.propose(task=gf.P, content="Forged [x](rb:link/" + "a" * 32 + ").")["code"], "content_invalid")
        self.assertEqual(self.propose(task=gf.P, content="Bare rb:link/" + "a" * 32 + " in text.")["code"], "content_invalid")
        # Cited note updated between propose and commit -> 409 audience_changed on commit, refreshed on preview
        p2 = self.propose(task=gf.P, content=f"Cites [Q](rh-handle:{handle_q}).",
                          links=[{"handle_sha256": hq_sha, "ref": note_q["ref"], "compartment": comp_q}])
        u_q = self.propose(task=gf.Q, content="Updated Q.", **self.update_fields(note_q, comp_q))
        self.assertEqual(self.commit(u_q)["status"], "committed")
        self.assertEqual(self.commit(p2, status=409)["code"], "audience_changed")
        refreshed = self.preview(p2["proposal_id"])
        self.assertNotEqual(refreshed["preview_digest"], p2["preview_digest"])
        self.assertEqual(refreshed["links"][0]["cited_revision"], "2")
        self.assertEqual(self.commit(refreshed)["status"], "committed")

    @staticmethod
    def note_link(note, compartment):
        """Propose fields citing `note` through a fresh sealed handle (the core unseals it into the links entry)."""
        handle = "sealed-handle-" + secrets.token_hex(8)
        return {"content": f"See [the note](rh-handle:{handle}).",
                "links": [{"handle_sha256": hashlib.sha256(handle.encode()).hexdigest(), "ref": note["ref"],
                           "compartment": compartment}]}

    def test_d2_a_note_link_outside_the_callers_read_scope_is_not_readable(self):
        comp_p, comp_q = self.cid("project", gf.P), self.cid("project", gf.Q)
        _pp, note_p = self.capture(task=gf.P, title="Only A reads P")
        _pq, note_q = self.capture(task=gf.Q, title="B reads Q")
        # Control: B reads Q, so B's note in X (readers A and B) may cite the Q note (readers A and B).
        self.assertEqual(self.propose(sub="sub-B", task=X, **self.note_link(note_q, comp_q))["status"], "proposed")
        # B cannot read P: the same act citing the P note is link_not_readable (the read scope), never a later code.
        self.assertEqual(self.propose(sub="sub-B", task=X, **self.note_link(note_p, comp_p))["code"], "link_not_readable")

    def test_d2_a_link_to_a_retired_note_is_not_readable(self):
        comp_p = self.cid("project", gf.P)
        _p, note = self.capture(task=gf.P, title="Soon retired")
        self.assertEqual(self.propose(task=gf.P, **self.note_link(note, comp_p))["status"], "proposed")
        self.retire(note["ref"])
        self.assertEqual(self.propose(task=gf.P, **self.note_link(note, comp_p))["code"], "link_not_readable")

    def test_d2_a_link_to_a_note_under_an_erasure_request_is_not_readable(self):
        comp_p = self.cid("project", gf.P)
        _p, note = self.capture(task=gf.P, title="Erasure requested")
        self.assertEqual(self.propose(task=gf.P, **self.note_link(note, comp_p))["status"], "proposed")
        store = self.gov.native
        real = store.note_head

        def flagged(ref):        # the read login's view of a live head an erasure request names
            head = real(ref)
            return {**head, "erasure_requested": True} if head and ref == note["ref"] else head
        store.note_head = flagged
        try:
            code = self.propose(task=gf.P, **self.note_link(note, comp_p))["code"]
        finally:
            store.note_head = real
        self.assertEqual(code, "link_not_readable")

    def test_d2_a_pre_d2_core_writes_link_text_verbatim(self):
        # B4, RelayBrain first: a core that predates D-2 signs no `via`. Its note is read and written exactly as
        # before D-2: the link-like text stays verbatim, no link row, agent-derived, no D-2 answer field.
        body = "Plain [r](relayhall:report/00000000-0000-4000-8000-000000000301) text."
        p = self.propose(task=gf.P, assertion=self.wa("propose", task=gf.P, drop=("via",)), content=body)
        self.assertEqual(p["status"], "proposed")
        self.assertFalse({"links", "retire"} & set(p))
        raw = gf.base64.b64decode(p["content_base64"]).decode()
        self.assertIn(body, raw)
        self.assertIn("\nauthority: agent-derived\n", raw)
        c = self.commit(p, assertion=self.wa("commit", drop=("via",)))
        self.assertEqual(c["status"], "committed")
        self.assertEqual(self.su.execute("SELECT count(*) FROM rb_notes.links WHERE deployment_id=%s AND from_ref=%s",
                                         (self.dep, c["ref"])).fetchone()[0], 0)
        for fields in ({"retire": False}, {"links": []}, {"nonce": "n-1"}):
            self.assertEqual(self.propose(task=gf.P, assertion=self.wa("propose", task=gf.P, drop=("via",)), **fields)["code"],
                             "content_invalid", fields)
        # The same content from a D-2 core is parsed: the report link has no revision.
        self.assertEqual(self.propose(task=gf.P, content=body)["code"], "link_revision_required")

    def test_d2_nonce_deduplicates_per_account_within_ttl(self):
        self.su.execute("UPDATE rb_governor.proposals SET status='refused' WHERE status='open'")
        self.swap(open_per_account=2)
        p1 = self.propose(task=gf.P, nonce="client-nonce-1", content="Idempotent propose.")
        p2 = self.propose(task=gf.P, nonce="client-nonce-1", content="Idempotent propose.")
        self.assertEqual(p2["proposal_id"], p1["proposal_id"])
        self.assertEqual(p2["preview_digest"], p1["preview_digest"])
        # Because p2 reused p1, only 1 of the 2 open slots is used: a second distinct proposal succeeds!
        p3 = self.propose(task=gf.P, nonce="client-nonce-2", content="Second slot.")
        self.assertEqual(p3["status"], "proposed")
        # Conflicting payload under the same nonce is refused
        self.assertEqual(self.propose(task=gf.P, nonce="client-nonce-1", content="Different body.", status=400)["code"],
                         "content_invalid")

    # ---- E854: a project write without a Task (migration 0024_governor_basis_kind) --------------------------------------
    def proposal_row(self, pid):
        return self.su.execute("SELECT basis_kind, project, task, target_kind, status FROM rb_governor.proposals"
                               " WHERE deployment_id=%s AND id=%s", (self.dep, pid)).fetchone()

    def test_e854_a_project_write_without_a_task_goes_through_the_native_door(self):
        before = len(self.ledger())
        p = self.propose(target={"kind": "project", "id": gf.P})
        self.assertEqual((p["status"], p["audience"]["basis"]["kind"], p["target"]["compartment"]["kind"]),
                         ("proposed", "project_write", "project"))
        raw = gf.base64.b64decode(p["content_base64"]).decode()
        self.assertIn(f"\nrelayhall_project: {gf.P}\n", raw)
        self.assertNotIn("relayhall-task-id", raw)
        self.assertEqual(self.preview(p["proposal_id"])["audience"]["basis"]["kind"], "project_write")
        c = self.commit(p)
        self.assertEqual((c["status"], c["sha256"]), ("committed", p["content_sha256"]))
        self.assertEqual(self.proposal_row(p["proposal_id"]), ("project_write", None, None, "project", "committed"))
        note = self.su.execute("SELECT project_id, task_id, owner_account FROM rb_notes.notes WHERE deployment_id=%s AND ref=%s",
                               (self.dep, c["ref"])).fetchone()
        self.assertEqual((note[1], note[2]), (None, gf.A))
        bodies = [row[1] for row in self.ledger()[before:]]
        self.assertTrue(bodies and all(b["schema_version"] == 2 and b["basis"] == "project_write" for b in bodies), bodies)

    def test_e854_update_and_retire_of_ones_own_project_note_without_a_task(self):
        comp_x = self.cid("project", X)
        p, c = self.capture(task=None, target={"kind": "project", "id": X}, title="Own X note")
        self.assertEqual(p["audience"]["basis"]["kind"], "project_write")
        upd = self.propose(content="Updated without a Task.", **self.update_fields(c, comp_x))
        self.assertEqual((upd["status"], upd["audience"]["basis"]["kind"]), ("proposed", "project_write"))
        c2 = self.commit(upd)
        self.assertEqual(c2["status"], "committed")
        ret = self.propose(content="Retired without a Task.", retire=True, **self.update_fields(c2, comp_x))
        self.assertEqual((ret["status"], ret["audience"]["basis"]["kind"]), ("proposed", "project_write"))
        self.assertEqual(self.commit(ret)["status"], "committed")
        self.assertTrue(self.head(c["ref"])[3])
        # B may write X too, but a note A captured is A's: not_own_note, for an update and for a retire
        _pb, cb = self.capture(task=None, target={"kind": "project", "id": X}, title="A again")
        for extra in ({}, {"retire": True}):
            self.assertEqual(self.propose(sub="sub-B", content="Not mine.", **extra, **self.update_fields(cb, comp_x))["code"],
                             "not_own_note", extra)

    def test_e854_the_stored_basis_is_immutable_and_shaped(self):
        p = self.propose(target={"kind": "project", "id": gf.P})
        for statement in ("UPDATE rb_governor.proposals SET basis_kind='personal' WHERE id=%s",
                          "UPDATE rb_governor.proposals SET basis_kind='task' WHERE id=%s"):
            with self.assertRaises(self.psycopg.Error) as caught:
                self.owner.execute(statement, (p["proposal_id"],))
            self.assertEqual(sqlstate(caught.exception), "23514", statement)
            self.assertIn("immutable proposal basis", str(caught.exception), statement)
        self.assertEqual(self.proposal_row(p["proposal_id"])[0], "project_write")
        with self.assertRaises(self.psycopg.Error) as caught:        # the write login cannot touch the column at all
            self.as_governor("UPDATE rb_governor.proposals SET basis_kind='personal' WHERE id=%s", (p["proposal_id"],))
        self.assertEqual(sqlstate(caught.exception), "42501")

    def test_e854_the_ledger_chain_verifies_across_schema_1_and_schema_2_rows(self):
        self.capture()                                               # schema 2 rows before
        legacy = {"kind": "write", "schema_version": 1, "decision_id": str(uuid.uuid4()), "op": "propose",
                  "phase": "decision", "decision": "allow", "reason": "allowed", "kf_code": None, "jti": "legacy",
                  "sub": "sub-A", "account": gf.A, "proposal_id": None, "target_compartment": None, "audience_digest": None,
                  "content_sha256": None, "kf_path_sha256": None, "task": None, "project": None, "acl_version": 1,
                  "generation": 1}
        self.su.execute("SELECT rb_governor.append_event(%s,%s::jsonb)", (self.dep, json.dumps(legacy)))
        self.capture(task=None, target={"kind": "project", "id": gf.P})   # schema 2 rows after
        rows = self.su.execute("SELECT seq, body::text, prev_hash, hash, body->>'schema_version' FROM rb_governor.ledger"
                               " WHERE deployment_id=%s ORDER BY seq", (self.dep,)).fetchall()
        prev = "0" * 64
        for seq, body, prev_hash, digest, _schema in rows:
            self.assertEqual(prev_hash, prev, seq)
            self.assertEqual(hashlib.sha256((prev_hash + body).encode()).hexdigest(), digest, seq)
            prev = digest
        schemas = [r[4] for r in rows]
        self.assertIn("1", schemas)
        self.assertEqual(schemas[-1], "2")
        self.assertGreater(schemas.index("1"), 0)
        for bad in ({**legacy, "schema_version": 2}, {**legacy, "schema_version": 2, "basis": "project"},
                    {**legacy, "schema_version": 3, "basis": None}):
            with self.assertRaises(self.psycopg.Error) as caught:
                self.su.execute("SELECT rb_governor.append_event(%s,%s::jsonb)", (self.dep, json.dumps(bad)))
            self.assertEqual(sqlstate(caught.exception), "23514", bad)

    def test_k2_native_public_and_group_notes_round_trip_and_0026_constraints(self):
        if not self.db.via_runner or os.environ.get(BASIS_MUTANT_ENV):
            return
        grp_id = "00000000-0000-4000-8000-000000000201"
        grp_store_cid = str(uuid.uuid4())
        with self.su.transaction():
            self.su.execute(
                "INSERT INTO rb_authority.compartments(id,deployment_id,kind,stable_id,label,state)"
                " VALUES(%s,%s,'group',%s,'Native Group','active')",
                (grp_store_cid, self.dep, grp_id),
            )
        self.store_cids[("group", grp_id)] = grp_store_cid
        pub_store_cid = str(
            self.su.execute(
                "SELECT id FROM rb_authority.compartments WHERE deployment_id=%s AND kind='base' AND stable_id='rb:public'",
                (self.dep,),
            ).fetchone()[0]
        )
        self.snapshot(
            shared_writers=[{"scope": "organisation", "accounts": [gf.A]}],
            group_spaces=[{
                "id": grp_id,
                "label": "Native Group",
                "active": True,
                "grants": [
                    {"subject_type": "user", "subject_id": gf.A, "operation": "read", "consent_ref": "group-read"},
                    {"subject_type": "user", "subject_id": gf.A, "operation": "write", "consent_ref": "group-write"},
                ],
            }],
        )

        # 1. Native Public note propose -> preview -> commit
        p_pub = self.propose(target={"kind": "public"}, tags=["public-tag"])
        self.assertEqual(p_pub["status"], "proposed", p_pub)
        self.assertEqual(p_pub["resolved_target"], {"kind": "public", "stable_id": None})
        self.assertEqual(p_pub["audience"]["basis"]["kind"], "public_write")
        c_pub = self.commit(p_pub)
        self.assertEqual(c_pub["status"], "committed")
        self.assertEqual(self.head(c_pub["ref"])[0], pub_store_cid)
        pub_raw = gf.base64.b64decode(p_pub["content_base64"])
        self.assertIn(b"visibility: public", pub_raw)

        # 2. Native Group note propose -> preview -> commit
        p_grp = self.propose(target={"kind": "group", "id": grp_id}, tags=["group-tag"])
        self.assertEqual(p_grp["status"], "proposed", p_grp)
        self.assertEqual(p_grp["resolved_target"], {"kind": "group", "stable_id": grp_id})
        self.assertEqual(p_grp["audience"]["basis"]["kind"], "group_write")
        c_grp = self.commit(p_grp)
        self.assertEqual(c_grp["status"], "committed")
        self.assertEqual(self.head(c_grp["ref"])[0], grp_store_cid)
        grp_raw = gf.base64.b64decode(p_grp["content_base64"])
        self.assertIn(b"visibility: group", grp_raw)
        self.assertIn(b"group: " + grp_id.encode(), grp_raw)
        self.assertNotIn(b"relayhall_project:", grp_raw)

        # 3. rb_governor.store_compartment returns NULL when compartment is disabled
        with self.su.transaction(force_rollback=True):
            self.su.execute("UPDATE rb_authority.compartments SET state='disabled' WHERE id=%s", (grp_store_cid,))
            resolved = self.su.execute(
                "SELECT rb_governor.store_compartment(%s,'group',%s)", (self.dep, grp_id)
            ).fetchone()[0]
            self.assertIsNone(resolved)


class Before0022Live(NativeTargetLive):
    """RB batch 2 leftover L1 on the installed base BEFORE 0022_documents (the runner holds at 20; no rb_documents,
    no provision-documents.sql): the wheel that carries DD-2 serving there must still commit notes. Only the tests
    named here run on this database; the inherited ones run on NativeTargetLive's."""

    @classmethod
    def make_database(cls):
        return GovernorDatabase("rb_n4pre_", documents=False)

    def test_l1_the_base_is_before_0022(self):
        self.assertEqual(self.su.execute("SELECT max(version) FROM rb_migrations.applied").fetchone()[0], 20)
        self.assertIsNone(self.su.execute("SELECT to_regnamespace('rb_documents')").fetchone()[0])
        with self.assertRaises(self.psycopg.Error) as caught:
            self.as_governor("SELECT count(*) FROM rb_documents.documents", ())
        self.assertEqual(caught.exception.sqlstate, "42P01")      # the one failure daily_commits reads as zero

    def test_l1_a_note_commit_succeeds_while_the_documents_table_does_not_exist(self):
        """Note commits are counted and written, documents count as zero, and the per-account cap still counts
        the notes."""
        _p, c = self.capture()
        self.assertEqual(c["status"], "committed")
        self.assertEqual(self.counts(c["ref"]), {"heads": 1, "revisions": 1, "notes": 1})
        day = int(time.time()) // 86400 * 86400
        mine = self.su.execute("SELECT count(*) FROM rb_governor.proposals WHERE deployment_id=%s AND account=%s"
                               " AND committed>=%s", (self.dep, gf.A, day)).fetchone()[0]
        self.assertGreaterEqual(mine, 1)
        self.assertEqual(self.gov.state.daily_commits(gf.A, day), mine)
        self.swap(daily_commits_per_account=mine)
        p = self.propose(task=gf.P)
        self.assertEqual(p["status"], "proposed")
        self.assertEqual(self.commit(p, status=429)["code"], "daily_cap")


for _name in [n for n in dir(NativeTargetLive) if n.startswith("test_")]:
    if _name not in Before0022Live.__dict__:
        setattr(Before0022Live, _name, None)       # not collected: the loader takes only callable test_* attributes
del _name


if __name__ == "__main__":
    unittest.main()
