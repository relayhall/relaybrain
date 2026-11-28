"""KF-CUT-T: the two named write targets, {"kind":"shared"} and {"kind":"project","id":<RelayHall project id>}.

They are naming aliases only. Each must resolve to exactly the compartment the opaque form {"kind":"compartment",
"id":<compartment id>} names, and be refused wherever that form is refused, with the same code: an account not on
the shared-area writer list, an ungranted, unknown or archived project (target_not_writable, no existence oracle),
shared in task context (audience_exceeds_basis), and an update whose named target is not the stored note's
compartment (target_not_writable). Synthetic identities only.
"""
import base64, hashlib, unittest, uuid
from support.governor_fixture import GovernorWorld, A, P, Q, R, S, G, SLUG, PRIV_A as gf_PRIV_A
from relaybrain.drivers.fabric import note_ref

SHARED_T = {"kind": "shared"}
PUBLIC_T = {"kind": "public"}
GRP_W = "00000000-0000-4000-8000-000000000201"
GRP_R = "00000000-0000-4000-8000-000000000202"


def project(pid):
    return {"kind": "project", "id": pid}


def group_target(gid):
    return {"kind": "group", "id": gid}


class NamedWorld(GovernorWorld):
    """The Governor world with account A on the shared-area writer list (governor.shared_notes)."""

    def make_governor(self, **settings):
        settings.setdefault("shared_notes", {"accounts": [A]})
        return super().make_governor(**settings)

    def group_spaces(self):
        g = lambda subject, op: {"subject_type": "user", "subject_id": subject, "operation": op, "consent_ref": f"group-{op}"}
        return [
            {"id": GRP_W, "label": "Group W", "active": True, "grants": [g(A, "read"), g(A, "write")]},
            {"id": GRP_R, "label": "Group R", "active": True, "grants": [g(A, "read")]},
        ]

    def opaque(self, target):
        """The opaque form a client would have had to send for the same named target."""
        if target == SHARED_T:
            return {"kind": "compartment", "id": self.base_cid("shared")}
        if target == PUBLIC_T:
            return {"kind": "compartment", "id": self.base_cid("public")}
        if target["kind"] == "group":
            return {"kind": "compartment", "id": self.cid("group", target["id"])}
        return {"kind": "compartment", "id": self.cid("project", target["id"])}

    def refused_without_kf(self, code, status=403, **fields):
        before = len(self.relay_calls())
        r = self.propose(status=status, **fields)
        self.assertEqual(r, {"protocol_version": 1, "status": "refused", "code": code})
        self.assertEqual(len(self.relay_calls()), before, "the broker must not be called")


class NamedSharedTarget(NamedWorld, unittest.TestCase):
    def test_shared_by_a_listed_writer_resolves_to_the_shared_base_compartment(self):
        prop = self.propose(target=SHARED_T)
        shared = self.base_cid("shared")
        self.assertEqual(prop["target"]["compartment"], {"id": shared, "label": "Knowledge Fabric: shared", "kind": "base", "stable_id": None})
        self.assertEqual(self.relay_calls("/v1/capture/preview")[-1][1]["target_scope"], "shared")
        done = self.commit(prop)
        self.assertEqual((done["status"], done["compartment"]["id"]), ("committed", shared))
        path = done["ref"][3:]
        self.assertTrue(path.startswith("knowledge/shared/") and path.count("/") == 2, path)

    def test_shared_gives_the_same_audience_and_digest_inputs_as_the_opaque_form(self):
        named, opaque = self.propose(target=SHARED_T), self.propose(target=self.opaque(SHARED_T))
        self.assertEqual(named["target"], opaque["target"])
        self.assertEqual(named["audience"], opaque["audience"])

    def test_shared_by_an_account_not_on_the_writer_list_is_target_not_writable(self):
        for sub in ("sub-B", "sub-C"):
            self.refused_without_kf("target_not_writable", sub=sub, target=SHARED_T)

    def test_shared_in_task_context_is_refused(self):
        # An Agent always writes in its bound Task: shared plus task context must stay refused (F5 §2.9 / K2).
        for task in (P, Q, G):
            self.refused_without_kf("task_context_shared_target_forbidden", task=task, target=SHARED_T)

    def test_shared_is_not_writable_when_the_shared_compartment_is_disabled(self):
        self.c.deactivate(self.base_cid("shared"), "test")
        self.refused_without_kf("target_not_writable", target=SHARED_T)


class NamedProjectTarget(NamedWorld, unittest.TestCase):
    def test_a_granted_project_resolves_to_exactly_that_projects_compartment(self):
        # In that project's task context (without one, E854's project-write basis decides; see the next test and
        # tests/test_governor_project_write.py), named or opaque alike (the equivalence grid below).
        for pid in (P, Q):
            prop = self.propose(task=pid, target=project(pid))
            self.assertEqual(prop["target"]["compartment"], {"id": self.cid("project", pid), "label": "Project " + {P: "P", Q: "Q"}[pid], "kind": "project", "stable_id": pid})
            done = self.commit(prop)
            self.assertEqual(done["compartment"]["id"], self.cid("project", pid))
            self.assertTrue(done["ref"][3:].startswith(f"knowledge/projects/{SLUG[pid]}/"), done["ref"])

    def test_a_project_without_task_context_is_decided_as_the_opaque_form_is(self):
        # E854: with no task context a project already in W(account) is its own implicit basis (project_write), named
        # or opaque alike; a declared private basis still makes it audience_exceeds_basis (INTERSECTION, unchanged).
        # KF-CUT-T stays a naming alias: both forms give the same answer.
        named, opaque = self.propose(target=project(P)), self.propose(target=self.opaque(project(P)))
        for prop in (named, opaque):
            self.assertEqual(prop["target"]["compartment"]["id"], self.cid("project", P))
            self.assertEqual(prop["audience"]["basis"]["kind"], "project_write")
        self.assertEqual(named["audience"], opaque["audience"])
        private = [{"ref": note_ref(gf_PRIV_A), "compartment": self.cid("personal", A)}]
        for target in (project(P), self.opaque(project(P))):
            self.refused_without_kf("audience_exceeds_basis", target=target, basis=private)

    def test_a_named_project_in_another_tasks_context_is_not_the_task_project(self):
        # The task is P; the named project is Q (readable by B as well): the target is Q, never P, and the
        # INTERSECTION rule refuses it exactly as it refuses the opaque Q compartment in P's task context.
        self.refused_without_kf("audience_exceeds_basis", task=P, target=project(Q))
        self.refused_without_kf("audience_exceeds_basis", task=P, target=self.opaque(project(Q)))
        same = self.propose(task=P, target=project(P))
        self.assertEqual(same["target"]["compartment"]["id"], self.cid("project", P))

    def test_an_ungranted_unknown_or_archived_project_is_the_same_target_not_writable(self):
        self.refused_without_kf("target_not_writable", target=project(R))          # A reads R, may not write it
        self.refused_without_kf("target_not_writable", sub="sub-B", target=project(P))   # B has no grant on P
        self.refused_without_kf("target_not_writable", target=project(str(uuid.uuid4())))  # no such project
        archived = [dict(p, active=False) if p["id"] == P else p for p in self.projects()]
        self.snapshot(projects=archived)
        self.refused_without_kf("target_not_writable", target=project(P))
        self.refused_without_kf("target_not_writable", target={"kind": "compartment", "id": self.cid("project", P)})

    def test_malformed_named_targets_are_content_invalid(self):
        lettered = "0a0b0c0d-0000-4000-8000-0000000000ef"
        for bad in ({"kind": "project", "id": "NOT-UUID"}, {"kind": "project", "id": lettered.upper()},
                    {"kind": "project"}, {"kind": "project", "id": P, "extra": 1}, {"kind": "shared", "id": P},
                    {"kind": "Shared"}, {"kind": "project", "id": 7}):
            self.refused_without_kf("content_invalid", status=400, target=bad)


class NamedTargetEquivalence(NamedWorld, unittest.TestCase):
    """Every (account, task context, named target) gives what the opaque form gives: the same refusal code, or
    the same target compartment and audience."""

    def outcome(self, sub, task, target):
        r = self.propose(status=None, sub=sub, task=task, target=target)
        if r.get("status") == "refused":
            return ("refused", r["code"])
        self.commit(r, sub=sub)          # close the proposal: the open-proposal ceiling is 20 per account
        return ("proposed", r["target"]["compartment"]["id"], r["audience"]["relayhall"]["readers"])

    def test_named_and_opaque_targets_agree_for_every_account_task_and_project(self):
        seen = set()
        for sub in ("sub-A", "sub-B", "sub-C"):
            for task in (None, P, G):
                for target in (SHARED_T, project(P), project(Q), project(R), project(S), project(G)):
                    named, opaque = self.outcome(sub, task, target), self.outcome(sub, task, self.opaque(target))
                    self.assertEqual(named, opaque, (sub, task, target))
                    seen.add(named[0])
        self.assertEqual(seen, {"proposed", "refused"}, "the grid must exercise both outcomes")


class NamedTargetWithRevision(NamedWorld, unittest.TestCase):
    def stored(self, **fields):
        done = self.commit(self.propose(**fields))
        raw = self.broker.notes[done["ref"][3:]]
        return {"ref": done["ref"], "compartment": done["compartment"]["id"]}, hashlib.sha256(raw).hexdigest()

    def test_a_named_target_with_revision_of_must_be_the_stored_notes_compartment(self):
        rev, sha = self.stored(task=P, target=project(P))
        ok = self.propose(task=P, content="Revised.", revision_of=rev, expected_revision=sha, target=project(P))
        self.assertEqual(ok["target"]["compartment"]["id"], self.cid("project", P))
        self.refused_without_kf("target_not_writable", task=P, content="Moved?", revision_of=rev, expected_revision=sha,
                                target=project(Q))
        self.refused_without_kf("target_not_writable", task=P, content="Moved?", revision_of=rev, expected_revision=sha,
                                target=SHARED_T)

    def test_shared_with_revision_of_a_shared_note_is_accepted_and_of_another_compartment_refused(self):
        rev, sha = self.stored(target=SHARED_T)
        ok = self.propose(content="Revised.", revision_of=rev, expected_revision=sha, target=SHARED_T)
        self.assertEqual(base64.b64decode(ok["content_base64"]).decode().count("visibility: shared"), 1)
        self.refused_without_kf("target_not_writable", content="Moved?", revision_of=rev, expected_revision=sha,
                                target=project(P))


class NamedPublicAndGroupTargets(NamedWorld, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.snapshot(group_spaces=self.group_spaces())

    def test_public_target_round_trip_resolved_target_and_preview_wording(self):
        prop = self.propose(target=PUBLIC_T)
        pub_cid = self.base_cid("public")
        self.assertEqual(
            prop["target"]["compartment"],
            {"id": pub_cid, "label": "Knowledge Fabric: public", "kind": "base", "stable_id": None},
        )
        self.assertEqual(prop["resolved_target"], {"kind": "public", "stable_id": None})
        self.assertEqual(prop["audience"]["basis"]["kind"], "public_write")
        self.assertIn("Public area: everyone can read this note", prop["audience"]["statement"])
        self.assertIn("approved public-area list", prop["audience"]["writers"])
        call = self.relay_calls("/v1/capture/preview")[-1]
        self.assertEqual(call[1]["target_scope"], "public")
        self.assertEqual(call[2]["X-KF-Relay-Area"], "public")
        raw = base64.b64decode(prop["content_base64"]).decode()
        self.assertIn("visibility: public", raw)
        done = self.commit(prop)
        self.assertEqual((done["status"], done["compartment"]["id"]), ("committed", pub_cid))
        self.assertTrue(done["ref"].startswith("kf:knowledge/public/"), done["ref"])
        got = self.get(done["ref"], pub_cid)
        self.assertEqual((got["status"], got["sha256"]), ("content", prop["content_sha256"]))
        # Update via revision_of with omitted target in task context is refused with task_context_shared_target_forbidden
        self.refused_without_kf(
            "task_context_shared_target_forbidden",
            task=P,
            content="Task update?",
            revision_of={"ref": done["ref"], "compartment": pub_cid},
            expected_revision=done["sha256"],
        )
        # Update via revision_of without task context succeeds
        upd = self.propose(
            content="Updated public note.",
            revision_of={"ref": done["ref"], "compartment": pub_cid},
            expected_revision=done["sha256"],
        )
        self.assertEqual(upd["resolved_target"], {"kind": "public", "stable_id": None})
        done_upd = self.commit(upd)
        self.assertEqual(done_upd["status"], "committed")

    def test_public_by_an_account_not_on_the_writer_list_is_target_not_writable(self):
        for sub in ("sub-B", "sub-C"):
            self.refused_without_kf("target_not_writable", sub=sub, target=PUBLIC_T)
            self.refused_without_kf("target_not_writable", sub=sub, target=self.opaque(PUBLIC_T))
        # Removing A from shared_writers before preview/commit refuses an open public proposal with target_not_writable
        prop = self.propose(target=PUBLIC_T)
        self.snapshot(shared_writers=[{"scope": "organisation", "accounts": []}], group_spaces=self.group_spaces())
        self.assertEqual(self.preview(prop["proposal_id"], status=403)["code"], "target_not_writable")
        self.assertEqual(self.commit(prop, status=403)["code"], "target_not_writable")

    def test_public_and_shared_reresolve_rejects_task_context_on_preview_and_commit(self):
        for target_spec in (PUBLIC_T, SHARED_T):
            prop = self.propose(target=target_spec)
            r_prev = self.preview(prop["proposal_id"], status=403, assertion=self.wa("preview", task=P))
            self.assertEqual(r_prev["code"], "task_context_shared_target_forbidden")
            r_comm = self.commit(prop, status=403, assertion=self.wa("commit", task=P))
            self.assertEqual(r_comm["code"], "task_context_shared_target_forbidden")
            # Audit event logged with reason task_context_shared_target_forbidden
            self.assertEqual(self.events()[-1]["reason"], "task_context_shared_target_forbidden")

    def test_group_target_round_trip_and_revocation_concealment(self):
        prop = self.propose(target=group_target(GRP_W))
        grp_cid = self.cid("group", GRP_W)
        self.assertEqual(
            prop["target"]["compartment"],
            {"id": grp_cid, "label": "Group W", "kind": "group", "stable_id": GRP_W},
        )
        self.assertEqual(prop["resolved_target"], {"kind": "group", "stable_id": GRP_W})
        self.assertEqual(prop["audience"]["basis"]["kind"], "group_write")
        self.assertEqual(prop["audience"]["basis"]["implicit"], "Group W")
        self.assertEqual(prop["audience"]["relayhall"]["readers"], {"accounts": ["Account A"], "groups": 0})
        # Declaring a private basis note when writing to a group compartment is refused by INTERSECTION (audience_exceeds_basis)
        private_basis = [{"ref": note_ref(gf_PRIV_A), "compartment": self.cid("personal", A)}]
        self.refused_without_kf("audience_exceeds_basis", target=group_target(GRP_W), basis=private_basis)
        call = self.relay_calls("/v1/capture/preview")[-1]
        self.assertEqual(call[1]["target_scope"], "group")
        self.assertEqual(call[2]["X-KF-Relay-Group"], GRP_W)
        self.assertNotIn("X-KF-Relay-Project", call[2])
        raw = base64.b64decode(prop["content_base64"]).decode()
        self.assertIn("visibility: group", raw)
        self.assertIn(f"group: {GRP_W}", raw)
        self.assertNotIn("relayhall_project:", raw)
        # Named and opaque group targets match identically
        opaque_prop = self.propose(target=self.opaque(group_target(GRP_W)))
        self.assertEqual(opaque_prop["target"], prop["target"])
        self.assertEqual(opaque_prop["resolved_target"], prop["resolved_target"])
        self.assertEqual(opaque_prop["audience"], prop["audience"])
        done = self.commit(prop)
        self.assertEqual((done["status"], done["compartment"]["id"]), ("committed", grp_cid))
        self.assertTrue(done["ref"].startswith(f"kf:knowledge/groups/{GRP_W}/"), done["ref"])
        got = self.get(done["ref"], grp_cid)
        self.assertEqual((got["status"], got["sha256"]), ("content", prop["content_sha256"]))
        # Read-only group, unknown group, and ungranted caller are refused with target_not_writable
        self.refused_without_kf("target_not_writable", target=group_target(GRP_R))
        self.refused_without_kf("target_not_writable", target=group_target(str(uuid.uuid4())))
        self.refused_without_kf("target_not_writable", sub="sub-B", target=group_target(GRP_W))
        for bad in ({"kind": "group"}, {"kind": "group", "id": "not-uuid"}, {"kind": "public", "id": GRP_W}):
            self.refused_without_kf("content_invalid", status=400, target=bad)
        # Revoking write grant before commit refuses opaque_prop on preview and commit
        self.snapshot(group_spaces=[
            {"id": GRP_W, "label": "Group W", "active": True,
             "grants": [{"subject_type": "user", "subject_id": A, "operation": "read", "consent_ref": "group-read"}]},
        ])
        self.assertEqual(self.preview(opaque_prop["proposal_id"], status=403)["code"], "target_not_writable")
        self.assertEqual(self.commit(opaque_prop, status=403)["code"], "target_not_writable")


if __name__ == "__main__":
    unittest.main()
