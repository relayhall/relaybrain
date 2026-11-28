"""Amendment E854 (card 001b6888): a project knowledge write without a Task.

When a write carries no task context and names a project that is already in the caller's write set W(account), that
project is the write's implicit basis (`project_write`). The kind is decided once at propose, stored with the proposal
(write_proposals.basis_kind), carried by every write ledger event (schema 2, `basis`) and answered as
audience.basis.kind; preview and commit re-check the STORED kind and never re-infer it. W(account), the declared basis
(INTERSECTION), the own-note rule, the ceilings and every refusal code are unchanged; `default` without a Task stays
personal. Acceptance tests T1-T11 of the amendment, against the broker double (tests/support/governor_fixture.py).
Synthetic identities only.
"""
import base64, hashlib, json, re, sqlite3, time, unittest, uuid
from support.governor_fixture import GovernorWorld, A, B, P, Q, R, S, G, SLUG, PRIV_A, relay_render, UTC
from relaybrain.control import Control
from relaybrain.drivers.fabric import note_ref
from relaybrain.foundation.postgres.migration_equality import _journal
from relaybrain.governor import _SqliteState

U = "00000000-0000-4000-8000-000000000109"      # a project A may write that the broker has no pinned directory for


def project(pid):
    return {"kind": "project", "id": pid}


class ProjectWriteWorld(GovernorWorld):
    def projects(self):
        g = lambda subject, op: {"subject_type": "user", "subject_id": subject, "operation": op, "consent_ref": "test"}
        return super().projects() + [{"id": U, "label": "Project U", "active": True, "grants": [g(A, "read"), g(A, "write")]}]

    def refused_without_kf(self, code, status=403, **fields):
        before = len(self.relay_calls())
        r = self.propose(status=status, **fields)
        self.assertEqual(r, {"protocol_version": 1, "status": "refused", "code": code}, fields)
        self.assertEqual(len(self.relay_calls()), before, "the broker must not be called")
        return r

    def row(self, pid):
        with self.c.connect() as db:
            db.row_factory = sqlite3.Row
            return dict(db.execute("SELECT * FROM write_proposals WHERE id=?", (pid,)).fetchone())

    def written(self):
        return [c for c in self.relay_calls("/v1/write/commit")]

    def grants_without(self, pid, subject, op):
        return [dict(p, grants=[g for g in p["grants"] if not (g["subject_id"] == subject and g["operation"] == op)])
                if p["id"] == pid else p for p in self.projects()]


class T1T2ProjectWriteWithoutTask(ProjectWriteWorld, unittest.TestCase):
    def test_t1_a_named_project_in_w_without_a_task_is_proposed_previewed_committed_and_read_back(self):
        prop = self.propose(target=project(P))
        self.assertEqual(prop["status"], "proposed")
        self.assertEqual(prop["target"]["compartment"], {"id": self.cid("project", P), "label": "Project P", "kind": "project", "stable_id": P})
        self.assertEqual(prop["audience"]["basis"]["kind"], "project_write")
        self.assertEqual(prop["audience"]["basis"]["implicit"], "Project P")
        again = self.preview(prop["proposal_id"])
        self.assertEqual(again["target"]["compartment"]["kind"], "project")
        self.assertEqual(again["audience"]["basis"]["kind"], "project_write")
        self.assertEqual((again["preview_digest"], again["content_base64"]), (prop["preview_digest"], prop["content_base64"]))
        done = self.commit(prop)
        self.assertEqual((done["status"], done["sha256"], done["compartment"]["id"]),
                         ("committed", prop["content_sha256"], self.cid("project", P)))
        raw = base64.b64decode(prop["content_base64"])
        self.assertEqual(self.broker.notes[done["ref"][3:]], raw)
        got = self.get(done["ref"], self.cid("project", P))
        self.assertEqual((got["status"], got["sha256"]), ("content", prop["content_sha256"]))
        row = self.row(prop["proposal_id"])
        self.assertEqual((row["basis_kind"], row["project"], row["task"], row["target_cid"], row["status"]),
                         ("project_write", None, None, self.cid("project", P), "committed"))

    def test_t2_no_task_id_reaches_the_broker_or_the_note(self):
        prop = self.propose(target=project(P))
        raw = base64.b64decode(prop["content_base64"]).decode()
        m = re.search(rf"^date: ({UTC})$", raw, re.M)
        self.assertEqual(raw, relay_render(title="Governor probe", date=m.group(1), updated=m.group(1), note_type="note",
                                           tags=[], visibility="project", account=A, project=P, task=None,
                                           body="A durable decision.\n\nWith detail."))
        self.assertIn(f"\nrelayhall_project: {P}\n", raw)
        self.assertIn(f"\ncaptured-by: relaybrain/{A}\n", raw)
        self.assertNotIn("relayhall-task-id", raw)
        headers = self.relay_calls("/v1/capture/preview")[-1][2]
        self.assertEqual(headers["X-KF-Relay-Project"], P)
        self.assertNotIn("X-KF-Task-Id", headers)
        self.commit(prop)
        self.assertNotIn("X-KF-Task-Id", self.written()[-1][2])
        audit = [a for a in self.broker.audit if a["tool"] == "write.commit"]
        self.assertNotIn("task_id", audit[-1])
        self.assertTrue(self.written()[-1][0] == "/v1/write/commit")


class T3T4T6Refusals(ProjectWriteWorld, unittest.TestCase):
    def test_t3_one_code_for_every_project_the_caller_cannot_write(self):
        answers = {}
        answers["read grant, no write grant"] = self.refused_without_kf("target_not_writable", target=project(R))
        answers["unknown project"] = self.refused_without_kf("target_not_writable", target=project(str(uuid.uuid4())))
        answers["write grant, no read grant"] = self.refused_without_kf("target_not_writable", target=project(S))
        answers["a project the caller cannot read"] = self.refused_without_kf("target_not_writable", sub="sub-B", target=project(P))
        before = len(self.written())
        answers["unmapped at the broker"] = self.propose(status=403, target=project(U))     # the broker answers project_unmapped
        self.assertEqual(self.events()[-1]["kf_code"], "project_unmapped")
        self.assertEqual(len(self.written()), before)
        self.snapshot(projects=[dict(p, active=False) if p["id"] == P else p for p in self.projects()])
        answers["archived project"] = self.refused_without_kf("target_not_writable", target=project(P))
        self.assertEqual({json.dumps(a, sort_keys=True) for a in answers.values()},
                         {json.dumps({"protocol_version": 1, "status": "refused", "code": "target_not_writable"}, sort_keys=True)},
                         answers)

    def test_t4_a_declared_private_basis_still_bounds_a_project_write(self):
        basis = [{"ref": note_ref(PRIV_A), "compartment": self.cid("personal", A)}]
        self.refused_without_kf("audience_exceeds_basis", target=project(P), basis=basis)
        self.assertEqual(self.events()[-1]["basis"], "project_write")       # decided after W, before the audience check

    def test_t6_a_project_outside_w_is_target_not_writable_before_any_audience_check(self):
        basis = [{"ref": note_ref(PRIV_A), "compartment": self.cid("personal", A)}]
        for target in (project(R), project(S), project(str(uuid.uuid4())), {"kind": "compartment", "id": self.cid("project", R)}):
            self.refused_without_kf("target_not_writable", target=target, basis=basis)
            self.assertIsNone(self.events()[-1]["basis"])
        self.refused_without_kf("target_not_writable", sub="sub-B", target=project(P), basis=basis)


class T5AuthorityAfterPropose(ProjectWriteWorld, unittest.TestCase):
    def test_t5_a_write_grant_removed_after_propose_refuses_preview_and_commit_and_writes_nothing(self):
        prop = self.propose(target=project(P))
        self.snapshot(projects=self.grants_without(P, A, "write"))
        self.assertEqual(self.preview(prop["proposal_id"], status=403)["code"], "target_not_writable")
        self.assertEqual(self.commit(prop, status=403)["code"], "target_not_writable")
        self.assertFalse(self.written())
        self.assertFalse([a for a in self.broker.audit if a["tool"] == "write.commit"])
        self.assertEqual([e["basis"] for e in self.events()[-2:]], ["project_write", "project_write"])

    def test_t5_never_re_based_on_the_personal_area_when_the_project_leaves_w(self):
        # The stored kind is re-checked: with the project gone from W the proposal is refused, never decided again as
        # a personal-basis write (which would give audience_exceeds_basis, a different answer).
        prop = self.propose(target=project(P))
        self.snapshot(projects=self.grants_without(P, A, "read"))
        self.assertEqual(self.commit(prop, status=403)["code"], "target_not_writable")
        self.assertFalse(self.written())

    def test_t5_a_reader_added_after_propose_is_audience_changed_at_commit(self):
        prop = self.propose(target=project(P))
        self.preview(prop["proposal_id"])
        widened = [dict(p, grants=p["grants"] + [{"subject_type": "user", "subject_id": B, "operation": "read",
                                                   "consent_ref": "test"}]) if p["id"] == P else p for p in self.projects()]
        self.snapshot(projects=widened)
        self.assertEqual(self.commit(prop, status=409)["code"], "audience_changed")
        self.assertFalse(self.written())
        again = self.preview(prop["proposal_id"])                  # the caller previews the wider audience again
        self.assertEqual(again["audience"]["relayhall"]["readers"]["accounts"], ["Account A", "Account B"])
        self.assertEqual(self.commit(again)["status"], "committed")


class T7T8UnchangedBases(ProjectWriteWorld, unittest.TestCase):
    def test_t7_default_without_a_task_stays_personal(self):
        for target in (None, {"kind": "default"}, {"kind": "personal"}):
            fields = {} if target is None else {"target": target}
            prop = self.propose(**fields)
            self.assertEqual(prop["target"]["compartment"]["id"], self.cid("personal", A))
            self.assertEqual(prop["audience"]["basis"]["kind"], "personal")
            self.assertEqual(self.row(prop["proposal_id"])["basis_kind"], "personal")
            self.assertEqual(self.events()[-1]["basis"], "personal")
        self.refused_without_kf("no_private_scope", sub="sub-C")
        self.refused_without_kf("no_private_scope", sub="sub-C", target={"kind": "default"})

    def test_t8_with_a_task_the_task_project_stays_the_basis(self):
        prop = self.propose(task=P)
        self.assertEqual((prop["target"]["compartment"]["id"], prop["audience"]["basis"]["kind"]), (self.cid("project", P), "task"))
        named = self.propose(task=P, target=project(P))
        self.assertEqual(named["audience"]["basis"]["kind"], "task")
        row = self.row(named["proposal_id"])
        self.assertEqual((row["basis_kind"], row["project"]), ("task", P))
        # A_RH(Q) = {A, B} is not within A_RH(P) = {A}: still refused in P's task context, although Q is in W(A)
        self.refused_without_kf("audience_exceeds_basis", task=P, target=project(Q))
        self.assertEqual(self.events()[-1]["basis"], "task")
        # the narrower direction stays allowed, and is still decided on the task's basis
        self.assertEqual(self.propose(task=Q, target=project(P))["audience"]["basis"]["kind"], "task")


class T9OwnProjectNoteUpdates(ProjectWriteWorld, unittest.TestCase):
    def note(self, sub="sub-A", pid=P, grp=None):
        token = self.wa("propose", sub=sub, **({"grp": grp} if grp else {}))
        done = self.commit(self.propose(assertion=token, target=project(pid)),
                           assertion=self.wa("commit", sub=sub, **({"grp": grp} if grp else {})))
        sha = hashlib.sha256(self.broker.notes[done["ref"][3:]]).hexdigest()
        return {"ref": done["ref"], "compartment": done["compartment"]["id"]}, sha

    def test_t9_an_update_of_ones_own_project_note_without_a_task_is_a_project_write(self):
        rev, sha = self.note()
        for target in (None, project(P)):
            fields = {"target": target} if target else {}
            prop = self.propose(content="Revised.", revision_of=rev, expected_revision=sha, **fields)
            self.assertEqual((prop["audience"]["basis"]["kind"], prop["target"]["compartment"]["id"]),
                             ("project_write", self.cid("project", P)))
            self.assertNotIn("X-KF-Task-Id", self.relay_calls("/v1/update/preview")[-1][2])
        done = self.commit(prop)
        self.assertEqual(done["status"], "committed")
        self.assertTrue(base64.b64decode(prop["content_base64"]).decode().endswith("\n---\n\nRevised.\n"))

    def test_t9_an_update_of_another_accounts_project_note_is_not_own_note(self):
        rev, sha = self.note(sub="sub-B", pid=G, grp=["team-claim"])       # B writes G through its group grant
        r = self.propose(assertion=self.wa("propose", grp=["team-claim"]), content="Mine now?", revision_of=rev,
                         expected_revision=sha, status=403)
        self.assertEqual(r["code"], "not_own_note")
        self.assertFalse(self.relay_calls("/v1/update/preview"))

    def test_t9_retire_is_the_native_targets_and_stays_unsupported_here(self):
        rev, sha = self.note()
        self.assertEqual(self.propose(content="Gone.", retire=True, revision_of=rev, expected_revision=sha,
                                      status=409)["code"], "unsupported_on_target")


class T10Ledger(ProjectWriteWorld, unittest.TestCase):
    def test_t10_every_write_event_carries_its_basis_and_the_chain_verifies_across_schema_1_and_2(self):
        # A schema-1 write event as the Governor wrote it before E854 (no `basis`), straight onto the chain.
        old = {"kind": "write", "schema_version": 1, "decision_id": str(uuid.uuid4()), "op": "propose", "phase": "decision",
               "decision": "allow", "reason": "allowed", "kf_code": None, "jti": "legacy", "sub": "sub-A", "account": A,
               "proposal_id": None, "target_compartment": None, "audience_digest": None, "content_sha256": None,
               "kf_path_sha256": None, "task": None, "project": None, "acl_version": 1, "generation": 1}
        with self.c.connect() as db:
            self.c.event(db, old)
        self.commit(self.propose(target=project(P)))                      # project_write
        self.commit(self.propose(task=P))                                 # task
        self.commit(self.propose())                                       # personal
        self.propose(target=project(R), status=403)                       # refused before any basis was decided
        events = self.events()
        self.assertEqual(events[0]["schema_version"], 1)
        self.assertNotIn("basis", events[0])
        new = events[1:]
        self.assertTrue(new and all(e["schema_version"] == 2 and "basis" in e for e in new))
        self.assertEqual([e["basis"] for e in new],
                         ["project_write"] * 3 + ["task"] * 3 + ["personal"] * 3 + [None])
        with self.c.connect() as db:
            journal = _journal(db)
            first = db.execute("SELECT body FROM events WHERE body LIKE '%\"jti\":\"legacy\"%'").fetchone()[0]
        self.assertTrue(journal["chain_valid"])
        self.assertEqual(json.loads(first), {**old, "ts": json.loads(first)["ts"]})
        # one byte changed in the schema-1 row breaks the chain: the check above is not vacuous
        with self.c.connect() as db:
            db.execute("UPDATE events SET body=replace(body,'legacy','legacx') WHERE body LIKE '%\"jti\":\"legacy\"%'")
            self.assertFalse(_journal(db)["chain_valid"])

    def test_t10_an_unknown_basis_never_reaches_the_ledger(self):
        with self.assertRaises(ValueError):
            Control.check_write_event({"op": "propose", "phase": "decision", "decision": "allow", "reason": "allowed",
                                       "basis": "project"})


class T11CeilingsUnchanged(ProjectWriteWorld, unittest.TestCase):
    def test_t11_the_twenty_first_open_project_write_proposal_is_refused(self):
        for _ in range(20):
            self.propose(target=project(P))
        r = self.propose(target=project(P), status=429)
        self.assertEqual(r["code"], "daily_cap")
        self.assertEqual((self.events()[-1]["reason"], self.events()[-1]["basis"]), ("open_ceiling", "project_write"))

    def test_t11_the_hundred_and_first_daily_project_write_commit_is_refused(self):
        for _ in range(100):
            self.commit(self.propose(target=project(P)))
        last = self.propose(target=project(P))
        before = len(self.written())
        self.assertEqual(self.commit(last, status=429)["code"], "daily_cap")
        self.assertEqual(len(self.written()), before)


class StoredBasisBackfill(unittest.TestCase):
    """A kf-target store created before E854: the column is added once and every row gets the basis the Governor
    inferred for it then (task project -> task, else base target -> shared, else personal)."""

    def test_rows_written_before_e854_get_the_basis_they_were_decided_on(self):
        import pathlib, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            control = Control(pathlib.Path(tmp) / "control.db")
            with control.connect() as db:
                db.executescript("""
                CREATE TABLE write_proposals(id TEXT PRIMARY KEY, sub TEXT, account TEXT, op TEXT,
                  kf_preview_id TEXT, kf_path TEXT, kf_path_sha256 TEXT, content_sha256 TEXT, byte_length INTEGER,
                  target_cid TEXT, target_kind TEXT, actor TEXT, project TEXT, task TEXT, expected_revision TEXT,
                  revision_of_ref TEXT, basis_json TEXT, digest TEXT, generation INTEGER, created INTEGER,
                  expires INTEGER, status TEXT, committed INTEGER, result_json TEXT);""")
                rows = {"in-task": ("project", P, "t1", "open"), "task-to-personal": ("personal", P, "t2", "committed"),
                        "shared": ("base", None, None, "committed"), "personal": ("personal", None, None, "open"),
                        "project-no-task": ("project", None, None, "refused")}
                for pid, (kind, prj, tsk, status) in rows.items():
                    db.execute("INSERT INTO write_proposals(id,target_kind,project,task,status) VALUES(?,?,?,?,?)",
                               (pid, kind, prj, tsk, status))
            _SqliteState(control)
            _SqliteState(control)                                         # a second start changes nothing
            with control.connect() as db:
                got = dict(db.execute("SELECT id,basis_kind FROM write_proposals").fetchall())
                columns = [r[1] for r in db.execute("PRAGMA table_info(write_proposals)")]
        self.assertEqual(got, {"in-task": "task", "task-to-personal": "task", "shared": "shared", "personal": "personal",
                               "project-no-task": "personal"})
        self.assertEqual(columns.count("basis_kind"), 1)


if __name__ == "__main__":
    unittest.main()
