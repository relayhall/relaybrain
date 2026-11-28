"""RB-11 Governor v0 (D-7) under the one Guardian: propose -> preview -> commit -> read back.

Drills G1, G2, G3, G5, G6 against a synthetic broker double (tests/support/governor_fixture.py), plus the
C.6 table, C.11 refusal shapes and C.16 limits. One test per control (see docs/governor.md), so a mutation
of one control reddens its own tests. Synthetic identities and a throwaway credential value only.
"""
import base64, calendar, hashlib, json, logging, pathlib, re, sqlite3, string, time, unittest, uuid
from unittest import mock
from support.governor_fixture import (GovernorWorld, A, B, C, P, Q, R, S, G, TASK, PREFIX, SHARED, PRIV_A, PRIV_B,
                                      SLUG, UTC, relay_render)
from relaybrain.drivers.fabric import note_ref
from relaybrain.governor import Governor, secret_suspect, STATUS
from relaybrain.control import AuditUnavailable
import relaybrain.governor as governor_module
import relaybrain.drivers.fabric as fabric_module

CORE_DIAL_SECONDS = 8.0     # the core's write dial timeout (write-door-v1 section 4: "deadline 8 s")


class _SkewedClock:
    """The `time` module with a monotonic clock a test moves forward. Patched into the governor and the kf
    driver modules only, so the test client's event loop keeps the real clock."""

    def __init__(self):
        self.skew = 0.0

    def monotonic(self):
        return time.monotonic() + self.skew

    def __getattr__(self, name):
        return getattr(time, name)


class G1RoundTrip(GovernorWorld, unittest.TestCase):
    def test_personal_note_without_task_bytes_equal_from_preview_to_read_back(self):
        prop = self.propose()
        self.assertEqual(prop["status"], "proposed")
        raw = base64.b64decode(prop["content_base64"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), prop["content_sha256"])
        self.assertEqual(prop["byte_length"], len(raw))
        text = raw.decode()
        m = re.search(rf"^date: ({UTC})$", text, re.M)
        self.assertEqual(text, relay_render(title="Governor probe", date=m.group(1), updated=m.group(1), note_type="note",
                                            tags=[], visibility="private", account=A, project=None, task=None,
                                            body="A durable decision.\n\nWith detail."))
        personal = self.cid("personal", A)
        self.assertEqual(prop["target"]["compartment"], {"id": personal, "label": "Account A", "kind": "personal", "stable_id": None})
        aud = prop["audience"]
        self.assertEqual(aud["rule"], "intersection")
        self.assertEqual(aud["relayhall"]["readers"], {"accounts": ["Account A"], "groups": 0})
        self.assertTrue(aud["relayhall"]["owner_only"])
        self.assertEqual(aud["knowledge_fabric"]["class"], "private:alpha")
        self.assertIn("household cross-read", aud["knowledge_fabric"]["sentence"])
        again = self.preview(prop["proposal_id"])
        self.assertEqual((again["content_base64"], again["preview_digest"]), (prop["content_base64"], prop["preview_digest"]))
        done = self.commit(prop)
        self.assertEqual(done["status"], "committed")
        self.assertEqual(done["sha256"], prop["content_sha256"])
        self.assertEqual(done["compartment"]["id"], personal)
        self.assertTrue(done["ref"].startswith("kf:" + PREFIX["alpha"]))
        self.assertTrue(re.fullmatch(UTC, done["committed_at"]))
        path = done["ref"][3:]
        self.assertEqual(self.broker.notes[path], raw)
        got = self.get(done["ref"], personal)
        self.assertEqual((got["status"], got["sha256"]), ("content", prop["content_sha256"]))
        self.assertEqual(base64.b64decode(got["content_base64"]), raw)

    def test_project_note_in_task_context_defaults_to_the_task_project(self):
        prop = self.propose(task=P, tags=["decision"])
        text = base64.b64decode(prop["content_base64"]).decode()
        self.assertIn(f"\ncaptured-by: relaybrain/{A}\nowner: {A}\nrelayhall_project: {P}\ngroup: {P}\nrelayhall-task-id: \"{TASK}\"\nai-first: true\n", text)
        self.assertIn("\nvisibility: project\n", text)
        self.assertEqual(prop["target"]["compartment"]["id"], self.cid("project", P))
        self.assertEqual(prop["audience"]["knowledge_fabric"]["class"], "base")
        self.assertIn("LiteLLM MCP", prop["audience"]["knowledge_fabric"]["sentence"])
        headers = self.relay_calls("/v1/capture/preview")[-1][2]
        self.assertEqual((headers["X-KF-Relay-Project"], headers["X-KF-Task-Id"]), (P, TASK))
        self.assertNotIn("X-KF-Relay-Actor", headers)
        done = self.commit(prop)
        self.assertTrue(done["ref"].startswith("kf:knowledge/projects/proj-p/"))
        got = self.get(done["ref"], self.cid("project", P))
        self.assertEqual(base64.b64decode(got["content_base64"]), base64.b64decode(prop["content_base64"]))

    def test_update_leg_renders_whole_note_and_a_stale_sha_is_revision_conflict(self):
        first = self.commit(self.propose())
        path = first["ref"][3:]
        stored = self.broker.notes[path].decode()
        old = "2026-01-02T03:04:05Z"
        stored = re.sub(rf"^date: {UTC}$", "date: " + old, stored, flags=re.M)
        self.broker.notes[path] = stored.encode()
        sha = hashlib.sha256(stored.encode()).hexdigest()
        rev = {"ref": first["ref"], "compartment": first["compartment"]["id"]}
        prop = self.propose(content="Revised body.", revision_of=rev, expected_revision=sha)
        text = base64.b64decode(prop["content_base64"]).decode()
        self.assertIn("\ndate: " + old + "\n", text)
        self.assertNotIn("\nupdated: " + old + "\n", text)
        self.assertTrue(text.endswith("\n---\n\nRevised body.\n"))
        self.assertEqual(self.relay_calls("/v1/update/preview")[-1][1]["path"], path)
        done = self.commit(prop)
        self.assertEqual(self.broker.notes[path], base64.b64decode(prop["content_base64"]))
        self.assertEqual(done["sha256"], prop["content_sha256"])
        before = self.broker.notes[path]
        stale = self.propose(content="Third.", revision_of=rev, expected_revision=sha, status=409)
        self.assertEqual(stale, {"protocol_version": 1, "status": "refused", "code": "revision_conflict"})
        self.assertEqual(self.broker.notes[path], before)

    def test_update_target_must_be_absent_or_the_stored_compartment(self):
        first = self.commit(self.propose())
        sha = hashlib.sha256(self.broker.notes[first["ref"][3:]]).hexdigest()
        rev = {"ref": first["ref"], "compartment": first["compartment"]["id"]}
        self.propose(revision_of=rev, expected_revision=sha, target={"kind": "personal"})
        r = self.propose(revision_of=rev, expected_revision=sha, target={"kind": "compartment", "id": self.cid("project", P)},
                         status=403)
        self.assertEqual(r["code"], "target_not_writable")

    def test_idempotent_commit_returns_the_stored_result(self):
        prop = self.propose()
        first = self.commit(prop)
        commits = len(self.relay_calls("/v1/write/commit"))
        self.assertEqual(self.commit(prop), first)
        self.assertEqual(len(self.relay_calls("/v1/write/commit")), commits)


class G2CompartmentRule(GovernorWorld, unittest.TestCase):
    def assertRefusedWithoutKF(self, code, status=403, **fields):
        before = len(self.relay_calls())
        r = self.propose(status=status, **fields)
        self.assertEqual(r, {"protocol_version": 1, "status": "refused", "code": code})
        self.assertEqual(len(self.relay_calls()), before, "the broker must not be called")
        last = self.events()[-1]
        self.assertEqual((last["phase"], last["decision"]), ("decision", "deny"))
        self.assertFalse([e for e in self.broker.audit if e["relay_decision"] == last["decision_id"]])
        return last

    def test_another_accounts_personal_compartment_is_target_not_writable(self):
        ev = self.assertRefusedWithoutKF("target_not_writable", target={"kind": "compartment", "id": self.cid("personal", B)})
        self.assertEqual(ev["reason"], "target_not_writable")

    def test_one_code_for_a_project_without_write_unknown_base_and_write_only(self):
        for cid in (self.cid("project", R), str(uuid.uuid4()), self.base_cid("shared"), self.base_cid("projects"),
                    self.cid("project", S)):     # S: write grant without read (N2: W = write AND read)
            self.assertRefusedWithoutKF("target_not_writable", task=P, target={"kind": "compartment", "id": cid})

    def test_no_private_scope_for_an_unmapped_account(self):
        self.assertRefusedWithoutKF("no_private_scope", sub="sub-C")

    def test_another_accounts_personal_compartment_is_target_not_writable_whether_or_not_its_owner_is_mapped(self):
        # C.5/C.11 (review r1 B1): no existence oracle. C has no identity-map entry; naming C's personal
        # compartment answers exactly like naming B's (mapped), an unknown id or a project without a write grant.
        for sub, owner in (("sub-A", C), ("sub-B", C), ("sub-C", A), ("sub-C", B)):
            ev = self.assertRefusedWithoutKF("target_not_writable", sub=sub,
                                             target={"kind": "compartment", "id": self.cid("personal", owner)})
            self.assertEqual(ev["reason"], "target_not_writable")

    def test_the_callers_own_unmapped_personal_compartment_keeps_no_private_scope(self):
        self.assertRefusedWithoutKF("no_private_scope", sub="sub-C", target={"kind": "compartment", "id": self.cid("personal", C)})
        self.assertRefusedWithoutKF("no_private_scope", sub="sub-C", target={"kind": "personal"})

    def test_basis_private_note_plus_project_target_exceeds_on_the_knowledge_fabric_plane(self):
        basis = [{"ref": note_ref(PRIV_A), "compartment": self.cid("personal", A)}]
        self.assertRefusedWithoutKF("audience_exceeds_basis", task=P, basis=basis)

    def test_relayhall_plane_broader_project_is_refused(self):
        # C.6 row 5: task in P, target Q in W, A_RH(Q)={A,B} not within A_RH(P)={A}; KF plane is BASE for both
        self.assertRefusedWithoutKF("audience_exceeds_basis", task=P, target={"kind": "compartment", "id": self.cid("project", Q)})
        # the narrower direction is allowed
        self.propose(task=Q, target={"kind": "compartment", "id": self.cid("project", P)})

    def test_no_task_project_target_row_4_and_4b(self):
        # E854 (C.6 row 4, amended): no task, a named project in W -> the project-write basis, allowed; row 4b: the
        # same with a declared private basis -> audience_exceeds_basis (INTERSECTION, unchanged).
        prop = self.propose(target={"kind": "compartment", "id": self.cid("project", P)})
        self.assertEqual(prop["audience"]["basis"]["kind"], "project_write")
        basis = [{"ref": note_ref(PRIV_A), "compartment": self.cid("personal", A)}]
        self.assertRefusedWithoutKF("audience_exceeds_basis", target={"kind": "compartment", "id": self.cid("project", P)},
                                    basis=basis)

    def test_unresolved_basis_row_6(self):
        other = [{"source": str(uuid.uuid4()), "compartment": "board-compartment"}]
        self.assertRefusedWithoutKF("audience_exceeds_basis", task=P, basis=other)
        self.propose(task=P, basis=other, target={"kind": "personal"})

    def test_shared_basis_row_7_and_group_grant_cover_the_caller(self):
        self.propose(task=P, basis=[{"ref": note_ref(SHARED), "compartment": self.base_cid("shared")}])
        token = self.wa("propose", task=G, grp=["team-claim"])
        self.propose(assertion=token)

    def test_basis_the_caller_cannot_read_or_a_wrong_compartment_is_basis_unreadable(self):
        self.assertRefusedWithoutKF("basis_unreadable", task=P,
                                    basis=[{"ref": note_ref(PRIV_B), "compartment": self.cid("personal", B)}])
        self.assertRefusedWithoutKF("basis_unreadable", task=P,
                                    basis=[{"ref": note_ref(SHARED), "compartment": self.cid("project", P)}])

    def test_update_of_a_note_not_stamped_by_the_same_account_is_not_own_note(self):
        for stamp in (f"captured-by: relaybrain/{B}", "captured-by: kf-broker/KF_CRED_X", ""):
            path = PREFIX["alpha"] + f"other-{len(stamp)}.md"
            text = f"---\ntitle: x\n{stamp}\n---\n\nbody captured-by: relaybrain/{A}\n"
            self.broker.add(path, text)
            sha = hashlib.sha256(text.encode()).hexdigest()
            self.assertRefusedWithoutKF("not_own_note", revision_of={"ref": note_ref(path), "compartment": self.cid("personal", A)},
                                        expected_revision=sha)

    def test_revision_of_another_accounts_private_note_is_refused_before_any_read(self):
        reads = len([c for c in self.broker.calls if c[0] == "note"])
        self.assertRefusedWithoutKF("target_not_writable", revision_of={"ref": note_ref(PRIV_B), "compartment": self.cid("personal", B)},
                                    expected_revision="0" * 64)
        self.assertEqual(len([c for c in self.broker.calls if c[0] == "note"]), reads)


class G3Attribution(GovernorWorld, unittest.TestCase):
    def test_ledger_kf_audit_and_note_stamp_join(self):
        token = self.wa("propose", task=P)
        prop = self.propose(assertion=token)
        commit_token = self.wa("commit")
        done = self.commit(prop, assertion=commit_token)
        jti = lambda t: __import__("jwt").decode(t, options={"verify_signature": False})["jti"]
        decided = [e for e in self.events() if e["proposal_id"] == prop["proposal_id"]]
        self.assertEqual([(e["op"], e["phase"], e["decision"]) for e in decided],
                         [("propose", "decision", "allow"), ("commit", "write-intent", "allow"), ("commit", "write-commit", "allow")])
        propose_ev, intent_ev, commit_ev = decided
        self.assertEqual((propose_ev["jti"], commit_ev["jti"]), (jti(token), jti(commit_token)))
        for e in decided:
            self.assertEqual((e["account"], e["sub"], e["kind"], e["schema_version"]), (A, "sub-A", "write", 2))
            self.assertEqual(e["basis"], "task")              # E854: schema 2 carries the stored basis kind
            self.assertEqual(e["content_sha256"], prop["content_sha256"])
            self.assertEqual(e["target_compartment"], self.cid("project", P))
            self.assertIsInstance(e["acl_version"], int)
            self.assertIsInstance(e["generation"], int)
        self.assertEqual((propose_ev["task"], propose_ev["project"]), (TASK, P))
        kf_prev = [a for a in self.broker.audit if a["relay_decision"] == propose_ev["decision_id"]]
        kf_commit = [a for a in self.broker.audit if a["relay_decision"] == commit_ev["decision_id"]]
        self.assertEqual([a["tool"] for a in kf_prev], ["capture.preview"])
        self.assertEqual([(a["tool"], a["account"], a["task_id"]) for a in kf_commit], [("write.commit", A, TASK)])
        self.assertIn(f"captured-by: relaybrain/{A}", self.broker.notes[done["ref"][3:]].decode())

    def test_negative_control_a_refused_proposal_has_a_ledger_row_and_no_kf_commit(self):
        self.propose(status=403, target={"kind": "compartment", "id": self.cid("personal", B)})
        deny = self.events()[-1]
        self.assertEqual((deny["decision"], deny["reason"], deny["account"]), ("deny", "target_not_writable", A))
        self.assertFalse(self.relay_calls())

    def test_the_relay_credential_never_surfaces(self):
        prop = self.propose(task=P)
        self.commit(prop)
        self.propose(status=403, target={"kind": "compartment", "id": self.cid("personal", B)})
        sent = [c[2] for c in self.relay_calls()]
        self.assertTrue(sent and all("X-KF-Credential" not in h for h in sent))  # the transport adds it, nothing above it
        with self.c.connect() as db:
            blob = "".join(str(r) for t in ("events", "write_proposals", "write_jti") for r in db.execute(f"SELECT * FROM {t}"))
        for text in (*self.responses, blob):
            self.assertNotIn(self.credential_value, text)
        self.assertTrue(self.broker.issued)
        for text in self.responses:
            for pid in self.broker.issued:
                self.assertNotIn(pid, text)   # the broker preview id never leaves RelayBrain


class G5ForgeryAndReplay(GovernorWorld, unittest.TestCase):
    def refused(self, assertion, verb="propose"):
        if verb == "propose":
            r = self.propose(assertion=assertion, status=403)
        else:
            r = self.call(verb, {"protocol_version": 1, "assertion": assertion, "proposal_id": str(uuid.uuid4())}, 403)
        self.assertEqual(r["code"], "assertion_invalid")
        self.assertFalse(self.relay_calls())

    def test_a_read_typed_token_carrying_every_write_claim_is_refused(self):
        self.refused(self.wa("propose", typ="rh-knowledge-assertion+jwt"))

    def test_a_write_assertion_for_another_verb_is_refused(self):
        self.refused(self.wa("preview"))
        self.refused(self.wa("commit"))
        self.refused(self.wa("propose"), verb="commit")

    def test_a_replayed_jti_is_refused(self):
        token = self.wa("propose")
        self.propose(assertion=token)
        self.assertEqual(self.propose(assertion=token, status=403)["code"], "assertion_invalid")
        self.assertEqual(len(self.relay_calls()), 1)

    def test_expired_wrong_kid_wrong_key_and_claim_shape(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        now = int(time.time())
        for token in (self.wa("propose", iat=now - 120, nbf=now - 130, exp=now - 90), self.wa("propose", kid="other"),
                      self.wa("propose", key=Ed25519PrivateKey.generate()), self.wa("propose", drop=("op",)),
                      self.wa("propose", tsk=TASK), self.wa("propose", tsk=TASK, prj=None),
                      self.wa("propose", tsk=TASK.upper(), prj=P), self.wa("propose", act="someone"),
                      self.wa("propose", aud="other-source"), self.wa("propose", jti="j" * 257),
                      self.wa("propose", exp=now + 120), "not.a.jwt"):
            self.refused(token)

    def test_the_read_verifier_refuses_a_write_assertion(self):
        r = self.client.post("/knowledge/get", json={"protocol_version": 2, "ref": note_ref(SHARED),
                                                      "compartment_id": self.base_cid("shared"), "limitBytes": 100,
                                                      "filter": {"version": 2, "kinds": ["docs"]},
                                                      "assertion": self.wa("propose")},
                             headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(r.status_code, 403)

    def test_content_with_a_frontmatter_block_is_content_invalid(self):
        for content in ("---\ncaptured-by: relaybrain/x\n---\nbody", "﻿---\nx: 1\n---\n", "\n  ---\nx\n---\n"):
            self.assertEqual(self.propose(content=content, status=400)["code"], "content_invalid")
        self.assertFalse(self.relay_calls())


class G6Snapshot(GovernorWorld, unittest.TestCase):
    def test_a_denied_or_stale_snapshot_is_unavailable(self):
        self.lc.reject()
        r = self.propose(status=503)
        self.assertEqual(r["code"], "unavailable")
        self.assertEqual(self.events()[-1]["reason"], "snapshot_refused")
        self.snapshot()
        with self.c.connect() as db:
            db.execute("UPDATE lifecycle SET expiry=?", (int(time.time()) - 11,))
        self.assertEqual(self.propose(status=503)["code"], "unavailable")

    def test_an_unknown_or_inactive_principal_is_unavailable(self):
        self.assertEqual(self.propose(sub="sub-nobody", status=503)["code"], "unavailable")
        self.assertEqual(self.events()[-1]["reason"], "authority_refused")

    def test_a_project_read_grant_changed_between_preview_and_commit_is_audience_changed(self):
        prop = self.propose(task=P)
        projects = self.projects()
        projects[0]["grants"].append({"subject_type": "user", "subject_id": B, "operation": "read", "consent_ref": "t"})
        self.snapshot(projects)
        self.assertEqual(self.commit(prop, status=409)["code"], "audience_changed")
        self.assertFalse(self.relay_calls("/v1/write/commit"))
        fresh = self.preview(prop["proposal_id"])
        self.assertNotEqual(fresh["preview_digest"], prop["preview_digest"])
        self.assertEqual(fresh["audience"]["relayhall"]["readers"]["accounts"], ["Account A", "Account B"])
        self.commit(fresh)

    def test_unchanged_grants_across_many_generations_still_commit(self):
        prop = self.propose(task=P)
        for _ in range(12):
            self.snapshot()
        self.assertGreaterEqual(self.generation, 13)
        self.assertEqual(self.commit(prop)["status"], "committed")


class CommitControls(GovernorWorld, unittest.TestCase):
    def test_preview_digest_and_expected_revision_must_match(self):
        prop = self.propose()
        self.assertEqual(self.commit(prop, digest="0" * 64, status=409)["code"], "preview_mismatch")
        self.assertEqual(self.commit(prop, expected="1" * 64, status=409)["code"], "preview_mismatch")
        self.assertFalse(self.relay_calls("/v1/write/commit"))

    def test_another_subject_cannot_preview_or_commit_the_proposal(self):
        prop = self.propose()
        self.assertEqual(self.preview(prop["proposal_id"], sub="sub-B", status=410)["code"], "proposal_expired")
        self.assertEqual(self.commit(prop, sub="sub-B", status=410)["code"], "proposal_expired")

    def test_the_write_ahead_event_precedes_the_kf_commit(self):
        prop = self.propose()
        seen = []
        self.broker.on_commit = lambda: seen.append([e["phase"] for e in self.events() if e["proposal_id"] == prop["proposal_id"]])
        self.commit(prop)
        self.assertEqual(seen, [["decision", "write-intent"]])

    def test_a_failed_intent_append_means_no_kf_call(self):
        prop = self.propose()
        real = self.c.write_event

        def failing(event, c=None):
            if event.get("phase") == "write-intent":
                raise AuditUnavailable()
            return real(event, c)
        with mock.patch.object(self.c, "write_event", side_effect=failing):
            r = self.commit(prop, status=503)
        self.assertEqual(r["code"], "unavailable")
        self.assertFalse(self.relay_calls("/v1/write/commit"))

    def test_a_read_back_that_differs_is_commit_unverified_with_the_ref(self):
        prop = self.propose()
        original = self.broker.__call__

        def tampering(method, target, body, timeout):
            if target.startswith("/v0/note"):
                self.broker.read_tamper.update(self.broker.notes)
            return original(method, target, body, timeout)
        self.driver._transport = tampering
        r = self.commit(prop, status=502)
        self.assertEqual(r["code"], "commit_unverified")
        self.assertTrue(r["ref"].startswith("kf:" + PREFIX["alpha"]))
        self.assertEqual([e["phase"] for e in self.events()][-1], "write-anomaly")

    # ---- r3 fix 1: commit_unverified carries the target compartment; the core seals a flagged revision
    # into a readable handle only when the refusal carries `ref` AND `compartment` (write-door-v1 section 4).
    def tamper_read_back(self):
        original = self.broker.__call__

        def tampering(method, target, body, timeout):
            if target.startswith("/v0/note"):
                self.broker.read_tamper.update(self.broker.notes)
            return original(method, target, body, timeout)
        self.driver._transport = tampering

    def restore_read_back(self):
        self.driver._transport = self.broker
        self.broker.read_tamper.clear()

    def test_commit_unverified_carries_the_compartment_the_committed_answer_carries(self):
        for task, kind, stable, label in ((None, "personal", A, "Account A"), (P, "project", P, "Project P")):
            committed = self.commit(self.propose(task=task))
            prop = self.propose(task=task)
            self.tamper_read_back()
            try:
                r = self.commit(prop, status=502)
            finally:
                self.restore_read_back()
            path = self.broker.audit[-1]["path"]
            compartment = {"id": self.cid(kind, stable), "label": label}
            self.assertEqual(r, {"protocol_version": 1, "status": "refused", "code": "commit_unverified",
                                 "ref": note_ref(path), "compartment": compartment}, kind)
            self.assertEqual(committed["compartment"], compartment, kind)
            self.assertEqual(self.broker.notes[path], base64.b64decode(prop["content_base64"]))   # it was written
        # no other refusal gained a field: a broker refusal at commit keeps the one three-key shape
        prop = self.propose()
        self.broker.commit_status = (409, "cas_conflict")
        self.assertEqual(self.commit(prop, status=409),
                         {"protocol_version": 1, "status": "refused", "code": "revision_conflict"})

    def test_the_committed_and_unverified_answers_share_one_compartment_builder(self):
        real = governor_module.commit_compartment
        with mock.patch.object(governor_module, "commit_compartment",
                               side_effect=lambda target: {**real(target), "label": "one builder"}):
            committed = self.commit(self.propose())
            prop = self.propose()
            self.tamper_read_back()
            try:
                unverified = self.commit(prop, status=502)
            finally:
                self.restore_read_back()
        self.assertEqual(committed["compartment"], {"id": self.cid("personal", A), "label": "one builder"})
        self.assertEqual(unverified["compartment"], committed["compartment"])

    # ---- r3 fix 2: the read-back never outlives the request deadline (the core dials with 8 s). ----
    def test_a_read_back_past_the_request_deadline_is_never_dialled(self):
        prop = self.propose()
        clock = _SkewedClock()
        # The broker commit spends the whole request budget. The old bound, max(deadline, now + kf_timeout),
        # would still dial a 4 s read-back past the deadline and answer a late `committed`.
        self.broker.on_commit = lambda: setattr(clock, "skew", self.gov.deadline_seconds + 0.5)
        reads = sum(1 for c in self.broker.calls if c[0] == "note")
        with mock.patch.object(governor_module, "time", clock), mock.patch.object(fabric_module, "time", clock):
            r = self.commit(prop, status=502)
        self.assertEqual(r["code"], "commit_unverified")
        path = self.broker.audit[-1]["path"]
        self.assertEqual(r["ref"], note_ref(path))
        self.assertEqual(self.broker.notes[path], base64.b64decode(prop["content_base64"]))   # written, not verified
        self.assertEqual(sum(1 for c in self.broker.calls if c[0] == "note"), reads)            # no late read dialled
        self.assertEqual([e["phase"] for e in self.events()][-1], "write-anomaly")

    def test_a_read_back_that_answers_after_the_request_deadline_is_commit_unverified(self):
        prop = self.propose()
        clock = _SkewedClock()
        original = self.broker.__call__

        def slow_read(method, target, body, timeout):
            out = original(method, target, body, timeout)
            if target.startswith("/v0/note"):
                clock.skew = self.gov.deadline_seconds + 0.5     # the read answers only after the deadline
            return out
        self.driver._transport = slow_read
        reads = sum(1 for c in self.broker.calls if c[0] == "note")
        with mock.patch.object(governor_module, "time", clock), mock.patch.object(fabric_module, "time", clock):
            r = self.commit(prop, status=502)
        self.assertEqual(r["code"], "commit_unverified")
        self.assertEqual(r["ref"], note_ref(self.broker.audit[-1]["path"]))
        self.assertEqual(sum(1 for c in self.broker.calls if c[0] == "note"), reads + 1)        # read, too late
        self.assertEqual([e["phase"] for e in self.events()][-1], "write-anomaly")

    def test_broker_refusals_map_to_c11_codes(self):
        cases = {(409, "cas_conflict"): "revision_conflict", (403, "egress_blocked"): "egress_blocked",
                 (429, "daily_cap"): "daily_cap", (410, "preview_expired"): "proposal_expired",
                 (403, "preview_unknown"): "proposal_expired", (500, "unexpected"): "unavailable"}
        for (status, code), mapped in cases.items():
            prop = self.propose()
            self.broker.commit_status = (status, code)
            r = self.commit(prop, status=STATUS[mapped])
            self.assertEqual(r["code"], mapped, (status, code))
            ev = self.events()[-1]
            self.assertEqual((ev["phase"], ev["decision"]), ("write-commit", "deny"))
        self.broker.commit_status = None
        self.broker.down = True
        self.assertEqual(self.propose(status=503)["code"], "unavailable")

    def test_kf_preview_refusals_map_to_c11_codes(self):
        self.broker.render_override = None
        for code, mapped in (("project_unmapped", "target_not_writable"), ("preview_cap", "unavailable"),
                             ("relay_headers_invalid", "internal_error")):
            with mock.patch.object(self.broker, "relay", return_value=(403 if code != "preview_cap" else 429,
                                                                       {"detail": {"code": code}})):
                gov = self.make_governor()
                gov._transport = self.broker.relay
                status, body = gov.handle("propose", {"protocol_version": 1, "assertion": self.wa("propose"),
                                                      "title": "t", "content": "c", "expected_revision": "absent"})
            self.assertEqual(body["code"], mapped, code)
            self.assertEqual(self.events()[-1]["kf_code"], code)


class ContentAndLimits(GovernorWorld, unittest.TestCase):
    def test_the_secret_pre_scan_refuses_key_shaped_values_before_the_broker(self):
        # The shapes (PEM, JWT, the two credential strings). The bare-value rules (E140) and their controls,
        # including the two entropy samples and the sha256 control that lived here, are SecretPreScanE140.
        samples = ["-----BEGIN OPENSSH PRIVATE KEY-----\nabc", "token eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLXZhbHVl",
                   "X-KF-Credential: " + "0123456789abcdef" * 4, "Authorization: Bearer abcdefghijklmnop"]
        for text in samples:
            self.assertTrue(secret_suspect(text), text)
            self.assertEqual(self.propose(content=text, status=403)["code"], "content_secret_suspect")
        self.assertEqual(self.propose(title="Bearer abcdefghijklmnop", status=403)["code"], "content_secret_suspect")
        self.assertFalse(self.relay_calls())
        fine = ("path knowledge/projects/relayhall/2026-10-11-governor-design-notes.md for " + A + " and " + P +
                "; bearer tokens are refused; the X-KF-Credential header; Bearer authentication")
        self.assertFalse(secret_suspect(fine))
        self.propose(content=fine)

    def test_expected_revision_stays_lower_case_hex(self):
        # the pre-scan's bare-hex pattern is its own name; the expected_revision shape is unchanged (r4 repair)
        rev = {"ref": note_ref(PRIV_A), "compartment": self.cid("personal", A)}
        upper = hashlib.sha256(b"e140 revision").hexdigest().upper()
        self.assertEqual(self.propose(status=400, revision_of=rev, expected_revision=upper)["code"], "content_invalid")
        self.assertFalse(self.relay_calls())

    def test_c16_limits(self):
        for fields in ({"title": ""}, {"title": "t" * 201}, {"content": "x" * 262145}, {"content": "é" * 131073},
                       {"tags": ["t%d" % i for i in range(17)]}, {"tags": ["Upper"]}, {"note_type": "Bad"},
                       {"basis": [{"source": "s", "compartment": "c"}] * 26}, {"kind": "attachment"},
                       {"expected_revision": "0" * 64}, {"target": {"kind": "group"}},
                       {"nonce": ""}, {"nonce": "n" * 129}, {"nonce": "bad space"},
                       {"retire": True}, {"retire": "yes"}, {"links": "bad"}, {"unknown": 1}):
            # (KF-CUT-T made {"kind":"shared"} a valid named target; tests/test_governor_named_targets.py covers it.)
            self.assertEqual(self.propose(status=400, **fields)["code"], "content_invalid", fields)
        self.propose(title="t" * 200, content="x" * 262144, tags=["t%d" % i for i in range(16)],
                     basis=[{"source": "s", "compartment": "c"}] * 25, target={"kind": "personal"}, nonce="n" * 128)
        self.assertFalse(any(c[0] == "/v1/write/commit" for c in self.broker.calls))

    def test_retire_and_links_are_unsupported_on_kf_target(self):
        rev = {"ref": note_ref(PRIV_A), "compartment": self.cid("personal", A)}
        sha = hashlib.sha256(self.broker.notes[PRIV_A]).hexdigest()
        self.assertEqual(self.propose(status=409, revision_of=rev, expected_revision=sha, retire=True)["code"],
                         "unsupported_on_target")
        self.assertEqual(self.propose(status=409, content="See [art](sha256:" + "a" * 64 + ").")["code"],
                         "unsupported_on_target")

    def test_a_pre_d2_core_propose_is_read_as_before_d2(self):
        # A write assertion without `via` comes from a core that predates D-2 (B4: RelayBrain deployed first). Its
        # propose is read exactly as before D-2: no governed-link parsing, so no D-2 refusal code that core cannot
        # read, and none of the D-2 fields. The same content from a D-2 core is parsed. (A comment, not a docstring:
        # the mutation proof reads `unittest -v` result lines by test name.)
        legacy = self.wa("propose", drop=("via",))
        body = ("Cites [r](relayhall:report/00000000-0000-4000-8000-000000000001) and [a](sha256:" + "a" * 64
                + "), names rh-handle:abc and [x](rb:link/" + "b" * 32 + ").")
        answer = self.propose(assertion=legacy, content=body)
        self.assertEqual(answer["status"], "proposed")
        self.assertFalse({"links", "retire"} & set(answer))
        self.assertIn(body, base64.b64decode(answer["content_base64"]).decode())
        self.assertIn("authority: agent-derived", base64.b64decode(answer["content_base64"]).decode())
        for fields in ({"retire": False}, {"links": []}, {"nonce": "n-1"}):
            self.assertEqual(self.propose(status=400, assertion=self.wa("propose", drop=("via",)), **fields)["code"],
                             "content_invalid", fields)
        # A D-2 core (via signed) gets the D-2 reading of the same content.
        self.assertEqual(self.propose(status=400, content=body)["code"], "content_invalid")
        self.assertEqual(self.propose(status=400, content="[r](relayhall:report/00000000-0000-4000-8000-000000000001)")["code"],
                         "link_revision_required")

    def test_client_nonce_deduplicates_within_ttl(self):
        first = self.propose(nonce="retry-key-1", content="Same body.")
        second = self.propose(nonce="retry-key-1", content="Same body.")
        self.assertEqual(second["proposal_id"], first["proposal_id"])
        self.assertEqual(self.propose(nonce="retry-key-1", content="Different body.", status=400)["code"], "content_invalid")

    def test_open_proposals_per_account_and_ttl(self):
        for _ in range(20):
            self.propose()
        self.assertEqual(self.propose(status=429)["code"], "daily_cap")
        self.assertEqual(self.propose(sub="sub-B")["status"], "proposed")
        with self.c.connect() as db:
            db.execute("UPDATE write_proposals SET expires=? WHERE account=?", (int(time.time()) - 1, A))
            pid = db.execute("SELECT id FROM write_proposals WHERE account=? LIMIT 1", (A,)).fetchone()[0]
        self.assertEqual(self.preview(pid, status=410)["code"], "proposal_expired")
        self.propose()
        self.assertEqual(self.gov.ttl, 540)
        prop = self.propose()
        expires = calendar.timegm(time.strptime(prop["expires_at"], "%Y-%m-%dT%H:%M:%SZ"))
        self.assertLessEqual(abs(expires - time.time() - 540), 3)

    def test_global_open_ceiling_stays_below_the_broker_preview_cap(self):
        gov = self.make_governor(open_total=2)
        for _ in range(2):
            self.assertEqual(gov.handle("propose", {"protocol_version": 1, "assertion": self.wa("propose"), "title": "t",
                                                    "content": "c", "expected_revision": "absent"})[0], 200)
        status, body = gov.handle("propose", {"protocol_version": 1, "assertion": self.wa("propose", sub="sub-B"),
                                              "title": "t", "content": "c", "expected_revision": "absent"})
        self.assertEqual((status, body["code"]), (503, "unavailable"))
        with self.assertRaises(ValueError):
            self.make_governor(open_total=50)

    def test_daily_commit_quota_per_account(self):
        gov = self.make_governor(daily_commits_per_account=1)
        from starlette.testclient import TestClient
        from relaybrain.http import application
        original = self.client
        try:
            with TestClient(application(self.s, gov)) as client:
                self.client = client
                self.commit(self.propose())
                self.assertEqual(self.commit(self.propose(), status=429)["code"], "daily_cap")
        finally:
            self.client = original

    def test_a_restarted_governor_holds_no_bytes(self):
        prop = self.propose()
        gov = self.make_governor()
        status, body = gov.handle("preview", {"protocol_version": 1, "assertion": self.wa("preview"),
                                              "proposal_id": prop["proposal_id"]})
        self.assertEqual((status, body["code"]), (410, "proposal_expired"))

    def test_stamps_defence_refuses_a_broker_that_renders_other_stamps(self):
        for bad in (lambda t: t.replace(f"captured-by: relaybrain/{A}", "captured-by: kf-broker/KF_CRED_X"),
                    lambda t: t.replace(f"owner: {A}", f"owner: {B}"),
                    lambda t: t.replace(f"owner: {A}\n", ""),
                    lambda t: t.replace("ai-first: true\n", "ai-first: true\nclawboard-task-id: \"x\"\n"),
                    lambda t: t.replace("visibility: private", "visibility: shared")):
            self.broker.render_override = bad
            self.assertEqual(self.propose(status=500)["code"], "internal_error")
        with self.c.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM write_proposals").fetchone()[0], 0)


# ---- E140: the bare-secret pre-scan (C.11 as amended) -------------------------------------------------
# Synthetic values only. The random-looking ones are derived from labels at run time: a 32-byte value as
# base64url is the shape most minted tokens have; a sha256 hex is the 64-hex shape.
_ALNUM = string.ascii_letters + string.digits


def _b64url(label):
    return base64.urlsafe_b64encode(hashlib.sha256(label.encode()).digest()).rstrip(b"=").decode()


def _alnum(label, n):
    return "".join(_ALNUM[b % 62] for b in hashlib.sha512(label.encode()).digest()[:n])


def _hex64(label):
    return hashlib.sha256(label.encode()).hexdigest()


def _draw(label, alphabet, n):
    """n characters over `alphabet`, derived from the label (sha512 blocks, one byte per character)."""
    out, i = "", 0
    while len(out) < n:
        out += "".join(alphabet[b % len(alphabet)] for b in hashlib.sha512(("%s/%d" % (label, i)).encode()).digest())
        i += 1
    return out[:n]


HEX = _hex64("e140 synthetic credential")
TOKEN43 = _b64url("e140 synthetic token 1")          # a typical draw (the 50384da run rule already refused it)
TOKEN43_TAIL = _b64url("e140 synthetic token 228")   # the first label whose draw sits at or below 4.5 bits
ALNUM36 = _alnum("e140 synthetic alnum 1", 36)       # below the old 40-character run floor
STD40 = base64.b64encode(hashlib.sha256(b"e140 synthetic std 1").digest()[:30]).decode()
RH_MINTED = "rh_live_" + _alnum("e140 key id", 12) + "." + _b64url("e140 synthetic rh secret")
RH_DEV = "rh_dev_fixture01.0123456789abcdefghij0123"   # the shape, low case mixing: only the shape rule sees it
COMMIT = hashlib.sha1(b"e140 synthetic commit").hexdigest()
UUID1 = str(uuid.UUID(bytes=hashlib.sha256(b"e140 synthetic uuid").digest()[:16], version=4))
# r5: single-case draws (each label is the first, counting from 1, whose draw has the property its test states)
_B36, _U36 = string.ascii_lowercase + string.digits, string.ascii_uppercase + string.digits
_B32 = string.ascii_uppercase + "234567"
SINGLE_CASE_64 = [("base36, 64", _draw("e140 base36 64 27", _B36, 64)),
                  ("upper-case base36, 64", _draw("e140 upper36 64 2", _U36, 64)),
                  ("base32, 64", _draw("e140 base32 64 49", _B32, 64))]
SINGLE_CASE_32 = [("base36, 32", _draw("e140 base36 32 1", _B36, 32)), ("base32, 32", _draw("e140 base32 32 1", _B32, 32))]
BASE_RUN_ONLY = [("lower-case letters, 64", _draw("e140 lower26 64 49", string.ascii_lowercase, 64)),
                 ("upper-case letters, 64", _draw("e140 upper26 64 11", string.ascii_uppercase, 64)),
                 ("base32 64, low case mixing", _draw("e140 base32 64 low mixing 17", _B32, 64))]
REDUCED88 = _draw("e140 reduced 88 1", string.ascii_lowercase[:12] + string.ascii_uppercase[:12] + string.digits[:6], 88)
# r6 (E140 final): tokens joined to a name or a path. Each label is the first, counting from 1, whose draw has the
# property its test states, and the name or path around it keeps the alphabet test over the whole piece silent.
ENV_BASE36_64 = _draw("e140 env base36 64 2", _B36, 64)        # above 4.5 bits
ENV_TOKEN43 = _b64url("e140 env token 59")                       # mixed-case, refused alone
PATH_BASE36_64 = _draw("e140 path base36 64 432", _B36, 64)    # at or below 4.5 bits, refused alone
URL_UPPER36_64 = _draw("e140 url upper36 64 205", _U36, 64)    # at or below 4.5 bits, refused alone


class SecretPreScanE140(GovernorWorld, unittest.TestCase):
    """One test per pre-scan control (docs/governor.md, "Secret pre-scan"): each control's mutation reddens
    its own test. Refusals go through the door: 403 content_secret_suspect, nothing reaches the broker."""

    def assert_refused(self, cases, field="content"):
        for name, text in cases:
            with self.subTest(case=name):
                self.assertTrue(secret_suspect(text))
                self.assertEqual(self.propose(status=403, **{field: text})["code"], "content_secret_suspect")
        self.assertFalse(self.relay_calls())

    def assert_passes(self, cases):
        for name, text in cases:
            with self.subTest(case=name):
                self.assertFalse(secret_suspect(text))
        self.assertEqual(self.propose(content="\n\n".join(text for _name, text in cases))["status"], "proposed")

    # -- the 64-hex rule ----------------------------------------------------------------------------------
    def test_a_bare_64_hex_value_is_refused(self):
        self.assert_refused([("alone", HEX), ("in prose", "The value for the drill is " + HEX + " (rotate it)."),
                             ("upper case", "Value:\n" + HEX.upper()),
                             ("its own block, digests named elsewhere", "Release pins are sha256 digests.\n\n" + HEX),
                             # r5 (B2): the digest vocabulary is matched as words. Each block holds a word that
                             # CONTAINS one (pin, hash, digest, sha, seal) and is not one: the value is bare.
                             ("contains pin: spin", "Spin up the drill with this one:\n" + HEX),
                             ("contains hash: hashtag", "No hashtag needed, the value is\n" + HEX),
                             ("contains digest: indigestion", "Gave me indigestion. Value:\n" + HEX),
                             ("contains sha: a name ending in -sha", "Natasha sent the value:\n" + HEX),
                             ("contains seal: sealed", "The envelope was sealed; value " + HEX)])
        self.assert_refused([("title", HEX)], field="title")

    def test_a_64_hex_value_its_block_marks_as_a_digest_passes(self):
        self.assert_passes([
            ("sha256 label", "sha256 " + "0123456789abcdef" * 4 + " for " + A + " and " + P),
            ("table under a sha256 header", "| artefact | sha256 |\n|---|---|\n| dist/relaybrain-0.1.0.whl | " + HEX + " |"),
            ("sha256sum lines", HEX + "  dist/relaybrain-0.1.0.whl\n" + _hex64("e140 other") + " *dist/relaybrain.tar.gz"),
            ("pins", "Pinned images:\n- relaybrain " + HEX),
            ("digest in the paragraph", "The manifest digest is\n" + HEX + "\nand it matches the release record."),
            # r5: a camelCase hump starts a digest word (left) and may follow one (right)
            ("compound packetSha", "packetSha: " + HEX), ("compound configDigest", "configDigest=" + HEX),
            ("compound contentHashBytes", "contentHashBytes " + HEX)])

    def test_a_credential_label_refuses_a_64_hex_value_even_in_a_digest_block(self):
        self.assert_refused([("label line", "Release digests (sha256) below.\nKF credential: " + HEX),
                             ("env assignment", "sha256 pins for the image:\nKF_CRED_RELAYBRAIN_DEV=" + HEX),
                             ("token word", "Checksums are listed below; the token " + HEX + " is the old one.")])

    # -- the entropy rule ---------------------------------------------------------------------------------
    def test_bare_high_entropy_tokens_are_refused(self):
        self.assertLessEqual(governor_module._entropy(TOKEN43_TAIL), 4.5)   # the 50384da run rule's blind spot
        self.assert_refused([("base64url 43, typical draw", TOKEN43), ("base64url 43, low-entropy draw", TOKEN43_TAIL),
                             ("random alphanumeric 36", "use " + ALNUM36 + " for now"),
                             ("standard base64 40", STD40),
                             ("assignment", "key=" + "q7Z" + "mK9xWv2R8pLt5NbY3cHfJ6dGs4uA1eTk0oPiQwErUy"),
                             ("key body", "AAAAC3NzaC1lZDI1NTE5AAAAIGq7ZmK9xWv2R8pLt5NbY3cHfJ6dGs4u/A1eTk0oPiQw+"),
                             ("88 characters over a reduced alphabet", REDUCED88),
                             ("after a word that ends in hash (r5: not a digest label)", "rehash: " + TOKEN43)])
        self.assert_refused([("title", "drill " + TOKEN43_TAIL)], field="title")
        # r5: the bar is capped at the base's 4.5 bits; under its own alphabet's bar this one would pass
        size = governor_module._alphabet(REDUCED88)[0]
        self.assertGreater(governor_module._entropy(REDUCED88), 4.5)
        self.assertLess(governor_module._entropy(REDUCED88),
                        governor_module.random_entropy(len(REDUCED88), size) - governor_module.ENTROPY_MARGIN)

    def test_a_64_character_single_case_random_token_is_refused(self):
        # r5 (B1): single-case tokens, judged against their own alphabet. The 64-character draws sit at or below
        # 4.5 bits, so the base run rule cannot refuse them: the alphabet test alone does. A bar over 64 symbols
        # or an absolute case-mixing floor (r4) passes them.
        for name, value in SINGLE_CASE_64:
            with self.subTest(case=name):
                self.assertLessEqual(governor_module._entropy(value), governor_module.BASE_RUN_BITS)
        self.assert_refused([(name, "the value " + value + " here") for name, value in SINGLE_CASE_64 + SINGLE_CASE_32])

    def test_the_base_run_rule_still_refuses_single_case_runs(self):
        # r5 (B1): no single-case token is refused less often than the 50384da pre-scan refused it. These draws are
        # above 4.5 bits and the alphabet test does not refuse them (one letter case alone has no expected case
        # mixing; the base32 draw mixes under the floor): only the kept base run rule does.
        for name, value in BASE_RUN_ONLY:
            with self.subTest(case=name):
                switching = governor_module._alphabet(value)[1]
                self.assertGreater(governor_module._entropy(value), governor_module.BASE_RUN_BITS)
                self.assertFalse(switching > 0 and governor_module._mixing(value) >= governor_module.MIXING_RATIO * switching)
        self.assert_refused([(name, "the value " + value + " here") for name, value in BASE_RUN_ONLY])

    # -- r6 (E140 final): a name or a path joined to a token never excuses it --------------------------------
    def assert_mixing_of_its_piece_is_under_the_floor(self, text):
        # why the alphabet test over the whole piece stays silent here: the name or path dilutes its case mixing
        piece = governor_module._CANDIDATE.search(text).group(0)
        self.assertLess(governor_module._mixing(piece), governor_module.MIXING_RATIO * governor_module._alphabet(piece)[1])

    def test_a_single_case_token_after_an_env_name_is_refused(self):
        # The kept base run rule judges case per run: `SESSION_SECRET=` makes the piece mixed-case, and r5 judged
        # case over the piece, so it never ran the rule here (and the line's case mixing is under the floor). The
        # second token, letters of one case above 4.5 bits, only the kept base run rule refuses.
        cases = [("UPPER_NAME=<lower-case base36 64>", "SESSION_SECRET=" + ENV_BASE36_64),
                 ("UPPER_NAME=<lower-case letters 64>", "SESSION_SECRET=" + BASE_RUN_ONLY[0][1])]
        for name, text in cases:
            with self.subTest(case=name):
                self.assert_mixing_of_its_piece_is_under_the_floor(text)
        self.assert_refused(cases)

    def test_a_mixed_case_token_assigned_to_a_name_is_judged_as_it_is_alone(self):
        # The value after `=` is judged against its own alphabet as it is alone: the upper-case name dilutes the
        # line's case mixing under the floor, and a mixed-case run is judged by no per-run test.
        text = "SESSION_SECRET=" + ENV_TOKEN43
        self.assertTrue(secret_suspect("the value " + ENV_TOKEN43 + " here"))
        self.assert_mixing_of_its_piece_is_under_the_floor(text)
        self.assert_refused([("UPPER_NAME=<base64url 43>", text)])

    def test_a_single_case_token_in_a_path_is_judged_as_it_is_alone(self):
        # A single-case run inside a path or a URL is judged against its own alphabet, as it is alone. These draws
        # sit at or below 4.5 bits (the kept base run rule cannot refuse them) and are refused alone; the path
        # makes the piece mixed-case and dilutes its case mixing under the floor.
        cases = [("Docs/Keys/<lower-case base36 64>.txt", "see Docs/Keys/" + PATH_BASE36_64 + ".txt"),
                 ("URL path ending in <upper-case base36 64>",
                  "see https://forge.example.org/api/v1/" + URL_UPPER36_64 + "?x=1")]
        for (name, text), value in zip(cases, (PATH_BASE36_64, URL_UPPER36_64)):
            with self.subTest(case=name):
                self.assertLessEqual(governor_module._entropy(value), governor_module.BASE_RUN_BITS)
                self.assertTrue(secret_suspect("the value " + value + " here"))
                self.assert_mixing_of_its_piece_is_under_the_floor(text)
        self.assert_refused(cases)

    def test_short_base64_of_known_strings_passes(self):
        self.assert_passes([("hello world", "base64 of hello world is " + base64.b64encode(b"hello world").decode()),
                            ("probe", "the probe body is " + base64.b64encode(b"governor probe").decode()),
                            ("note", base64.b64encode(b"RelayHall note 7").decode() + " decodes to a note title")])

    def test_mixed_case_names_pass_on_their_case_mixing(self):
        # r5: these are above 4.5 bits, the bar the entropy test never exceeds, so entropy alone would refuse
        # them: the case-mixing floor is what passes them. The last one the 50384da run rule refused (a
        # mixed-case run of 40+ above 4.5 bits): the base run rule is kept for single-case pieces only.
        high = ["KnowledgeFabricWizardry/QuarterlyBudgetJunctionsExport.md",
                "AbsolutelyQuixoticJukeboxFlight/WardenVexingDogmaSymptom.md"]
        for name in high:
            self.assertGreater(governor_module._entropy(name), governor_module.BASE_RUN_BITS)
        run = re.match(r"[A-Za-z0-9+/]{40,}", high[-1]).group(0)
        self.assertGreater(governor_module._entropy(run), governor_module.BASE_RUN_BITS)
        names = ["KnowledgeBackup/ZephyrGovernor.md", "Documents/QuarterlyBudget/KnowledgeFabricWizard.md",
                 "SharedCanonical/QuarterlyBudgetReview.md"] + high
        self.assert_passes([(name, "moved to " + name) for name in names])

    def test_case_mixing_without_random_entropy_passes(self):
        # these switch case/digit class as often as a token does; only the entropy comparison passes them
        self.assert_passes([("fiscal quarters", "quarters FY2026Q1FY2026Q2FY2026Q3FY2026Q4 in one cell"),
                            ("chess moves", "opening e2e4e7e5g1f3b8c6f1b5a7a6b5a4g8f6 from the notes")])

    def test_an_rh_credential_shape_is_refused(self):
        self.assert_refused([("minted shape", RH_MINTED), ("low-entropy dev key", "dev key " + RH_DEV)])

    def test_uuids_and_long_hex_inside_a_token_run_are_cut_out(self):
        # (r5: the words around the UUID stay under 16 characters, so the floor's mutation stays on its own test)
        self.assert_passes([("uuid in a name", "see SyncPolicy-" + UUID1 + "-ExportTask for the export"),
                            ("commit in a name", "artefact TaskSync-" + COMMIT + "-ExportArchive")])

    def test_a_base64_digest_right_after_its_label_passes(self):
        self.assert_passes([
            ("sha256 label", "sha256: " + base64.b64encode(hashlib.sha256(b"e140 artefact").digest()).decode()),
            ("SRI", '<script integrity="sha384-' + base64.b64encode(hashlib.sha384(b"e140 bundle").digest()).decode() + '">'),
            ("digest label", "digest " + _b64url("e140 synthetic digest") + ".")])

    # -- ordinary content (no single control: every rule must leave it alone) -------------------------------
    def test_ordinary_content_passes(self):
        self.assert_passes([
            ("prose", "Bearer tokens are refused; the X-KF-Credential header names the broker credential; "
                      "path knowledge/projects/relayhall/2026-10-11-governor-design-notes.md."),
            ("uuids", "task " + A + ", project " + P + ", card " + UUID1 + " and " + UUID1.upper()),
            ("url with a long path", "https://forge.example.org/RelayHall/relaybrain/src/branch/claude/"
                                     "rb11-governor-v0-writepath-20261011/docs/governor-contract.md"),
            ("url with a commit", "https://forge.example.org/RelayHall/RelayBrain/commit/" + COMMIT + "/src/relaybrain/Governor.py"),
            ("code identifiers", "ContentAndLimits.test_the_secret_pre_scan_refuses_key_shaped_values_before_the_broker "
                                 "calls relaybrain.governor.Governor._bare_hex_credential"),
            ("git commit", "commit " + COMMIT + " on the lane branch"),
            ("polish prose", "Zażółć gęślą jaźń. Przegląd bramki zapisu zakończony: wynik pozytywny, sprawdzono "
                             "12 października 2026 r.; notatka dla zespołu, bez żadnych sekretów."),
            ("markdown rules", "|---|---|---|\n" + "=" * 40 + "\n" + "-" * 40)])

    # -- the refusal carries the code alone -----------------------------------------------------------------
    def test_the_refusal_names_no_value_in_the_answer_the_ledger_or_the_logs(self):
        class Capture(logging.Handler):
            def __init__(self):
                super().__init__(logging.DEBUG)
                self.lines = []

            def emit(self, record):
                self.lines.append(record.getMessage() + repr(record.args) + repr(record.exc_info))
        capture, root = Capture(), logging.getLogger()
        level = root.level
        root.addHandler(capture)
        root.setLevel(logging.DEBUG)
        try:
            # each answer is refused by two independent rules, so no single control's mutation reddens this test
            self.propose(status=403, content="Credential for the drill:\n\n" + HEX + "\n\n" + TOKEN43_TAIL)
            self.propose(status=403, title="drill " + RH_MINTED)
        finally:
            root.removeHandler(capture)
            root.setLevel(level)
        events = self.events()
        self.assertEqual([(e["phase"], e["decision"], e["reason"]) for e in events[-2:]],
                         [("decision", "deny", "content_secret_suspect")] * 2)
        with self.c.connect() as db:
            tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            stored = repr([db.execute("SELECT * FROM " + t).fetchall() for t in tables])
        seen = "\n".join(self.responses) + json.dumps(events) + stored + "\n".join(capture.lines)
        for value in (HEX, TOKEN43_TAIL, RH_MINTED):
            for i in range(0, len(value) - 11):
                self.assertNotIn(value[i:i + 12], seen)
        self.assertFalse(self.relay_calls())


class WireAndConfig(GovernorWorld, unittest.TestCase):
    def test_http_shapes(self):
        h = {"Authorization": "Bearer " + self.secret}
        self.assertEqual(self.client.post("/knowledge/write/propose", json={}).status_code, 401)
        r = self.client.post("/knowledge/write/propose", content=b"{not json", headers=h)
        self.assertEqual((r.status_code, r.json()), (400, {"protocol_version": 1, "status": "refused", "code": "content_invalid"}))
        r = self.client.post("/knowledge/write/propose", json={"protocol_version": 2}, headers=h)
        self.assertEqual(r.json()["code"], "content_invalid")
        self.assertEqual(self.client.post("/knowledge/write/propose", content=b"x" * 1048577, headers=h).status_code, 413)
        self.assertEqual(self.client.post("/knowledge/write/delete", json={}, headers=h).status_code, 404)
        self.assertEqual(self.client.get("/knowledge/write/propose", headers=h).status_code, 405)

    def test_without_a_governor_block_the_write_routes_do_not_exist(self):
        from starlette.testclient import TestClient
        from relaybrain.http import application
        with TestClient(application(self.s)) as client:
            r = client.post("/knowledge/write/propose", json={}, headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(r.status_code, 404)

    def test_config_refuses_the_read_credential_as_the_write_credential(self):
        with self.assertRaises(ValueError):
            Governor(self.c, self.g, self.s, self.driver, {"credential_file": self.driver.credential_file})
        with self.assertRaises(ValueError):
            Governor(self.c, self.g, self.s, self.driver, {"credential_file": "relative/path"})
        with self.assertRaises(ValueError):
            self.make_governor(proposal_ttl_seconds=600)

    def test_the_default_request_deadline_answers_inside_the_cores_8_s_dial(self):
        example = json.loads((pathlib.Path(__file__).resolve().parents[1] / "deployment" / "governor" /
                              "config.governor.example.json").read_text())["governor"]
        default = Governor(self.c, self.g, self.s, self.driver, {"credential_file": str(self.cred)}).deadline_seconds
        self.assertEqual((default, example["request_deadline_seconds"]), (7.0, 7.0))
        self.assertLessEqual(default, CORE_DIAL_SECONDS - 1.0)   # one second of headroom inside the core's dial

    def test_ledger_enums_are_closed(self):
        with self.assertRaises(ValueError):
            self.c.write_event({"op": "delete", "phase": "decision", "decision": "allow", "reason": "allowed"})
        with self.assertRaises(ValueError):
            self.c.write_event({"op": "propose", "phase": "decision", "decision": "allow", "reason": "because"})
        with self.assertRaises(ValueError):
            self.c.write_event({"op": "propose", "phase": "decision", "decision": "allow", "reason": "allowed", "content": "x"})


if __name__ == "__main__":
    unittest.main()
