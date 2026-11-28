"""RB-11 Amendment A1 (owner ruling E258(2)): non-project notes through the Governor.

A side note or a MOC-type note that belongs to no project goes into the shared knowledge area (the base
compartment kf:shared, root of knowledge/shared/ only) for an account the deployment lists in
governor.shared_notes.accounts; every connector of that account qualifies (RelayBrain sees the account).
The account's own private compartment stays writable as in v0. Everything else stays shut: other accounts'
private notes, the sources area, the base projects folder, the curator's moc-/hub- files and the shared
sub-folders (hubs, wrap-ups, canonical), notes another writer stamped, and shared writes from task context.
Without the block nobody writes the shared area (fail closed). Synthetic identities only.
"""
import base64, hashlib, importlib.util, io, json, pathlib, re, unittest, uuid
from contextlib import redirect_stdout
from starlette.testclient import TestClient
from support.governor_fixture import GovernorWorld, A, B, C, P, TASK, PREFIX, SHARED, PRIV_A, UTC, relay_render
from relaybrain.drivers.fabric import note_ref
from relaybrain.governor import Governor, STATUS
from relaybrain.http import application

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXAMPLE = json.loads((ROOT / "deployment" / "governor" / "config.governor.example.json").read_text())
_spec = importlib.util.spec_from_file_location("preflight_governor", ROOT / "deployment" / "governor" / "preflight_governor.py")
pf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pf)
BODY = "A durable decision.\n\nWith detail."


def fm_lines(text):
    return re.match(r"^---\n(.*?\n)---\n", text, re.S).group(1).splitlines()


class SharedWorld(GovernorWorld):
    """The Governor world with governor.shared_notes listing account A."""
    shared_accounts = (A,)

    def make_governor(self, **settings):
        settings.setdefault("shared_notes", {"accounts": list(self.shared_accounts)})
        return super().make_governor(**settings)

    def shared(self):
        return {"kind": "compartment", "id": self.base_cid("shared")}

    def assertRefusedWithoutKF(self, code, status=403, **fields):
        before = len(self.relay_calls())
        r = self.propose(status=status, **fields)
        self.assertEqual(r, {"protocol_version": 1, "status": "refused", "code": code})
        self.assertEqual(len(self.relay_calls()), before, "the broker must not be called")
        last = self.events()[-1]
        self.assertEqual((last["phase"], last["decision"], last["reason"]), ("decision", "deny", code))
        return last

    def note_reads(self):
        return len([c for c in self.broker.calls if c[0] == "note"])


class E258SharedNotes(SharedWorld, unittest.TestCase):
    def test_s1_a_side_note_round_trips_with_the_e189_stamps(self):
        prop = self.propose(target=self.shared(), tags=["side-note"])
        raw = base64.b64decode(prop["content_base64"])
        text = raw.decode()
        date = re.search(rf"^date: ({UTC})$", text, re.M).group(1)
        self.assertEqual(text, relay_render(title="Governor probe", date=date, updated=date, note_type="note",
                                            tags=["side-note"], visibility="shared", account=A, project=None,
                                            task=None, body=BODY))
        lines = fm_lines(text)
        # E189 fill rule for a non-project note: owner = the account behind captured-by; no group (no project).
        self.assertIn(f"captured-by: relaybrain/{A}", lines)
        self.assertIn(f"owner: {A}", lines)
        self.assertIn("visibility: shared", lines)
        for key in ("group:", "relayhall_project:", "relayhall-task-id:", "clawboard-task-id:"):
            self.assertFalse([ln for ln in lines if ln.startswith(key)], key)
        shared = self.base_cid("shared")
        self.assertEqual(prop["target"]["compartment"], {"id": shared, "label": "Knowledge Fabric: shared", "kind": "base", "stable_id": None})
        aud = prop["audience"]
        self.assertEqual(aud["relayhall"]["readers"], {"accounts": ["Account A", "Account B", "Account C"], "groups": 0})
        self.assertFalse(aud["relayhall"]["owner_only"])
        self.assertEqual(aud["knowledge_fabric"]["class"], "base")
        self.assertIn("LiteLLM MCP", aud["knowledge_fabric"]["sentence"])
        self.assertEqual(aud["basis"]["implicit"], "Knowledge Fabric: shared")
        call = self.relay_calls("/v1/capture/preview")[-1]
        self.assertEqual(call[1]["target_scope"], "shared")
        self.assertEqual(call[2]["X-KF-Relay-Area"], "shared")
        for absent in ("X-KF-Relay-Actor", "X-KF-Relay-Project", "X-KF-Task-Id"):
            self.assertNotIn(absent, call[2])
        again = self.preview(prop["proposal_id"])
        self.assertEqual((again["content_base64"], again["preview_digest"]), (prop["content_base64"], prop["preview_digest"]))
        done = self.commit(prop)
        self.assertEqual((done["status"], done["sha256"]), ("committed", prop["content_sha256"]))
        self.assertEqual(done["compartment"], {"id": shared, "label": "Knowledge Fabric: shared"})
        path = done["ref"][3:]
        self.assertTrue(path.startswith("knowledge/shared/") and path.count("/") == 2, path)
        self.assertEqual(self.broker.notes[path], raw)
        got = self.get(done["ref"], shared)
        self.assertEqual((got["status"], got["sha256"]), ("content", prop["content_sha256"]))
        self.assertEqual(base64.b64decode(got["content_base64"]), raw)
        last = self.events()[-1]
        self.assertEqual((last["phase"], last["account"], last["target_compartment"]), ("write-commit", A, shared))

    def test_a_moc_type_note_is_a_shared_note_of_type_moc(self):
        prop = self.propose(target=self.shared(), title="Map of the governance notes", note_type="moc")
        text = base64.b64decode(prop["content_base64"]).decode()
        self.assertIn("type: moc", fm_lines(text))
        done = self.commit(prop)
        self.assertFalse(done["ref"].rsplit("/", 1)[1].startswith(("moc-", "hub-")))

    def test_the_account_updates_its_own_shared_note(self):
        first = self.commit(self.propose(target=self.shared()))
        path = first["ref"][3:]
        old = "2026-01-02T03:04:05Z"
        stored = re.sub(rf"^date: {UTC}$", "date: " + old, self.broker.notes[path].decode(), flags=re.M)
        self.broker.notes[path] = stored.encode()
        sha = hashlib.sha256(stored.encode()).hexdigest()
        rev = {"ref": first["ref"], "compartment": first["compartment"]["id"]}
        prop = self.propose(content="Revised side note.", revision_of=rev, expected_revision=sha)
        text = base64.b64decode(prop["content_base64"]).decode()
        self.assertIn("date: " + old, fm_lines(text))
        self.assertIn("visibility: shared", fm_lines(text))
        call = self.relay_calls("/v1/update/preview")[-1]
        self.assertEqual((call[1]["path"], call[2]["X-KF-Relay-Area"]), (path, "shared"))
        self.commit(prop)
        self.assertEqual(self.broker.notes[path], base64.b64decode(prop["content_base64"]))

    def test_every_connector_of_the_account_writes_the_shared_area(self):
        # RelayBrain sees the account (the pairwise sub), never the connector: two connectors of account A carry
        # the same sub with different jti and grp claims, and both write.
        for grp in ([], ["team-claim"]):
            prop = self.propose(assertion=self.wa("propose", grp=grp), target=self.shared())
            done = self.commit(prop, assertion=self.wa("commit", grp=grp))
            self.assertEqual(done["status"], "committed")

    def test_the_accounts_own_private_compartment_stays_writable(self):
        personal = self.cid("personal", A)
        for target in ({"kind": "default"}, {"kind": "personal"}, {"kind": "compartment", "id": personal}):
            prop = self.propose(target=target)
            self.assertEqual(prop["target"]["compartment"]["id"], personal)
            self.assertEqual(self.commit(prop)["compartment"]["id"], personal)

    def test_a_declared_shared_basis_is_allowed_s4(self):
        self.propose(target=self.shared(), basis=[{"ref": note_ref(SHARED), "compartment": self.base_cid("shared")}])


OLD_WRITERS = "RelayBrain Governor (one Knowledge Fabric credential) on behalf of RelayHall accounts"
KF_BASE = ("Every Knowledge Fabric credential with content reads can read this on the Knowledge Fabric plane, "
           "including the LiteLLM MCP (read-only)")
KF_PRIVATE = ("Both household actors' private-DM credentials can read this on the Knowledge Fabric plane "
              "(household cross-read)")
OTHER = "f0e1d2c3-0000-4000-8000-000000000001"     # a second listed account (synthetic)


class E260SharedPreviewWording(SharedWorld, unittest.TestCase):
    """E260(2): a shared-area preview says plainly, at the top of its audience block, that everyone can read the
    note and that it is never private, and its writers line names the approved shared-area list. The wording is
    preview text only: it is not in the note bytes and not in the preview digest."""

    def test_the_shared_preview_says_everyone_can_read_the_note(self):
        prop = self.propose(target=self.shared())
        sentence = ("Shared area: everyone can read this note (every RelayHall account this source admits and every "
                    "Knowledge Fabric reader credential); it is never private. Writers: the approved shared-area list "
                    f"(1 account: {A[:8]}…)")
        for answer in (prop, self.preview(prop["proposal_id"])):
            aud = answer["audience"]
            self.assertEqual(list(aud)[0], "statement", "the plain sentence opens the audience block")
            self.assertEqual(aud["statement"], sentence)
            self.assertNotIn(A, aud["statement"], "account ids are redacted to 8 characters")
            raw = base64.b64decode(answer["content_base64"])
            self.assertNotIn(b"everyone can read", raw, "the sentence is preview text, never note bytes")

    def test_the_shared_writers_line_names_the_approved_list(self):
        aud = self.propose(target=self.shared())["audience"]
        self.assertEqual(aud["writers"], "RelayBrain Governor (one Knowledge Fabric credential) on behalf of the "
                                         f"approved shared-area list (1 account: {A[:8]}…)")

    def test_two_listed_accounts_render_two_accounts(self):
        self.gov = self.make_governor(shared_notes={"accounts": [OTHER, A]})
        self.client.__exit__(None, None, None)
        self.client = TestClient(application(self.s, self.gov))
        self.client.__enter__()
        aud = self.propose(target=self.shared())["audience"]
        self.assertEqual(aud["writers"], "RelayBrain Governor (one Knowledge Fabric credential) on behalf of the "
                                         f"approved shared-area list (2 accounts: {A[:8]}…, {OTHER[:8]}…)")
        self.assertNotIn(OTHER, json.dumps(aud))

    def test_the_wording_changes_neither_the_note_bytes_nor_the_digest(self):
        prop = self.propose(target=self.shared())
        shared = self.base_cid("shared")
        self.assertEqual(prop["preview_digest"], Governor.digest(prop["proposal_id"], prop["content_sha256"], shared,
                                                                 prop["expected_revision"], "*", "base"))
        raw = base64.b64decode(prop["content_base64"])
        date = re.search(rf"^date: ({UTC})$", raw.decode(), re.M).group(1)
        self.assertEqual(raw.decode(), relay_render(title="Governor probe", date=date, updated=date, note_type="note",
                                                    tags=[], visibility="shared", account=A, project=None, task=None,
                                                    body=BODY))
        done = self.commit(prop)
        self.assertEqual(done["sha256"], prop["content_sha256"])
        self.assertEqual(self.broker.notes[done["ref"][3:]], raw)

    def test_private_and_project_previews_keep_their_wording_byte_for_byte(self):
        personal, project = self.cid("personal", A), self.cid("project", P)
        pinned = [
            ({}, {"rule": "intersection",
                  "relayhall": {"compartment": {"id": personal, "label": "Account A", "kind": "personal"},
                                "readers": {"accounts": ["Account A"], "groups": 0}, "owner_only": True},
                  "knowledge_fabric": {"class": "private:alpha", "sentence": KF_PRIVATE},
                  # E854 adds basis.kind (the stored implicit basis kind); every other word stays as it was
                  "basis": {"kind": "personal", "implicit": "Account A", "declared": 0, "resolved": 0, "unresolved": 0},
                  "writers": OLD_WRITERS}),
            ({"task": P}, {"rule": "intersection",
                           "relayhall": {"compartment": {"id": project, "label": "Project P", "kind": "project"},
                                         "readers": {"accounts": ["Account A"], "groups": 0}, "owner_only": False},
                           "knowledge_fabric": {"class": "base", "sentence": KF_BASE},
                           "basis": {"kind": "task", "implicit": "Project P", "declared": 0, "resolved": 0,
                                     "unresolved": 0},
                           "writers": OLD_WRITERS}),
        ]
        for fields, expected in pinned:
            prop = self.propose(**fields)
            for answer in (prop, self.preview(prop["proposal_id"])):
                self.assertEqual(json.dumps(answer["audience"]), json.dumps(expected), fields)


class E258Refusals(SharedWorld, unittest.TestCase):
    def test_an_account_not_listed_is_target_not_writable(self):
        for sub in ("sub-B", "sub-C"):
            self.assertRefusedWithoutKF("target_not_writable", sub=sub, target=self.shared())

    def test_task_context_cannot_write_the_shared_area_s2(self):
        self.assertRefusedWithoutKF("task_context_shared_target_forbidden", task=P, target=self.shared())

    def test_a_declared_private_project_or_other_source_basis_is_refused_s3(self):
        self.assertRefusedWithoutKF("audience_exceeds_basis", target=self.shared(),
                                    basis=[{"ref": note_ref(PRIV_A), "compartment": self.cid("personal", A)}])
        project_note = self.commit(self.propose(task=P))
        self.assertRefusedWithoutKF("audience_exceeds_basis", target=self.shared(),
                                    basis=[{"ref": project_note["ref"], "compartment": self.cid("project", P)}])
        self.assertRefusedWithoutKF("audience_exceeds_basis", target=self.shared(),
                                    basis=[{"source": str(uuid.uuid4()), "compartment": "board-compartment"}])

    def test_other_private_compartments_sources_and_the_base_projects_folder_stay_shut(self):
        for cid in (self.cid("personal", B), self.cid("personal", C), self.base_cid("sources"), self.base_cid("projects")):
            self.assertRefusedWithoutKF("target_not_writable", target={"kind": "compartment", "id": cid})

    def test_a_disabled_shared_compartment_is_not_writable(self):
        self.c.deactivate(self.base_cid("shared"), "test")
        self.assertRefusedWithoutKF("target_not_writable", target=self.shared())

    def test_a_curator_moc_or_hub_file_is_never_read_or_updated(self):
        for path in ("knowledge/shared/hubs/moc-index.md", "knowledge/shared/hub-topics.md", "knowledge/shared/moc-mine.md"):
            text = f"---\ntitle: nav\ncaptured-by: relaybrain/{A}\n---\n\nlinks\n"   # even a forged own stamp
            self.broker.add(path, text)
            reads = self.note_reads()
            self.assertRefusedWithoutKF("target_not_writable", revision_of={"ref": note_ref(path), "compartment": self.base_cid("shared")},
                                        expected_revision=hashlib.sha256(text.encode()).hexdigest())
            self.assertEqual(self.note_reads(), reads, "a navigation note is never fetched")

    def test_a_note_in_a_shared_sub_folder_is_never_updated(self):
        for path in ("knowledge/shared/wrap-ups/w.md", "knowledge/shared/canonical/c.md", "knowledge/shared/hubs/h.md"):
            text = f"---\ntitle: sub\ncaptured-by: relaybrain/{A}\n---\n\nbody\n"
            self.broker.add(path, text)
            self.assertRefusedWithoutKF("target_not_writable", revision_of={"ref": note_ref(path), "compartment": self.base_cid("shared")},
                                        expected_revision=hashlib.sha256(text.encode()).hexdigest())

    def test_a_shared_note_another_writer_stamped_is_not_own_note(self):
        for stamp in ("captured-by: kf-broker/KF_CRED_X", f"captured-by: relaybrain/{B}", ""):
            path = f"knowledge/shared/side-{len(stamp)}.md"
            text = f"---\ntitle: side\n{stamp}\n---\n\nbody captured-by: relaybrain/{A}\n"
            self.broker.add(path, text)
            self.assertRefusedWithoutKF("not_own_note", revision_of={"ref": note_ref(path), "compartment": self.base_cid("shared")},
                                        expected_revision=hashlib.sha256(text.encode()).hexdigest())

    def test_a_rendered_reserved_name_is_refused_for_every_target_kind(self):
        # A title such as "MOC: X" slugs to moc-x; the driver never reads such a note back, so v0 wrote it and then
        # answered commit_unverified. A1 refuses it at propose, before any write, whatever the target.
        for stem, fields in (("moc-index", {"target": self.shared()}), ("hub-topics", {"target": self.shared()}),
                             ("moc-diary", {}), ("hub-p", {"task": P})):
            self.broker.path_stem = stem
            r = self.propose(status=403, **fields)
            self.assertEqual(r, {"protocol_version": 1, "status": "refused", "code": "reserved_name"})
            self.assertEqual(self.events()[-1]["reason"], "reserved_name")
        self.assertFalse(self.relay_calls("/v1/write/commit"))
        with self.c.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM write_proposals").fetchone()[0], 0)

    def test_a_reserved_title_leaves_no_broker_preview(self):
        # dd59ef60: a title that slugs to moc-*/hub-* used to be refused only after the broker had issued its preview,
        # leaving an orphan preview (on the one relay credential's preview cap) that the open ceilings never counted.
        self.broker.slug_titles = True
        for title, fields in (("MOC: Index", {"target": self.shared()}), ("hub   topics", {"target": self.shared()}),
                              ("Moc - Diary", {}), ("HUB: p", {"task": P})):
            r = self.propose(status=403, title=title, **fields)
            self.assertEqual(r, {"protocol_version": 1, "status": "refused", "code": "reserved_name"})
            self.assertEqual(self.events()[-1]["reason"], "reserved_name")
        self.assertEqual(self.broker.previews, {}, "a reserved title must leave no broker preview")
        self.assertFalse(self.relay_calls("/v1/capture/preview"))
        with self.c.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM write_proposals").fetchone()[0], 0)
        # Only the slug's start is reserved: the word elsewhere in a title is an ordinary capture.
        ok = self.propose(title="Notes on MOC: index", target=self.shared())
        self.assertEqual(ok["status"], "proposed")
        self.assertEqual(len(self.broker.previews), 1)

    def test_the_brokers_reserved_name_code_maps_to_reserved_name(self):
        relay = self.broker.relay
        self.gov._transport = lambda target, body, headers, timeout: (
            (403, {"detail": {"code": "reserved_name"}}) if target == "/v1/capture/preview" else relay(target, body, headers, timeout))
        r = self.propose(status=403, target=self.shared())
        self.assertEqual(r["code"], "reserved_name")
        self.assertEqual((self.events()[-1]["reason"], self.events()[-1]["kf_code"]), ("reserved_name", "reserved_name"))

    def test_stamps_defence_for_a_shared_note(self):
        for bad in (lambda t: t.replace("ai-first: true\n", f"group: {P}\nai-first: true\n"),
                    lambda t: t.replace("ai-first: true\n", f"relayhall_project: {P}\nai-first: true\n"),
                    lambda t: t.replace("ai-first: true\n", "group: shared\nai-first: true\n"),
                    lambda t: t.replace("visibility: shared", "visibility: project"),
                    lambda t: t.replace("visibility: shared", "visibility: private"),
                    lambda t: t.replace(f"owner: {A}", f"owner: {B}"),
                    lambda t: t.replace(f"owner: {A}\n", "")):
            self.broker.render_override = bad
            self.assertEqual(self.propose(status=500, target=self.shared())["code"], "internal_error")
        self.broker.render_override = None
        for stem in ("hubs/note", "wrap-ups/note", "canonical/note"):     # a path outside the shared root
            self.broker.path_stem = stem
            self.assertEqual(self.propose(status=500, target=self.shared())["code"], "internal_error")
        with self.c.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM write_proposals").fetchone()[0], 0)

    def test_the_ceilings_are_the_accounts_ceilings_unchanged(self):
        self.assertEqual((self.gov.open_per_account, self.gov.open_total, self.gov.daily_commits, self.gov.ttl), (20, 40, 100, 540))
        self.gov.open_per_account = 1
        self.propose()                                   # a personal proposal holds the one open slot
        self.assertEqual(self.propose(status=429, target=self.shared())["code"], "daily_cap")
        self.assertEqual(self.events()[-1]["reason"], "open_ceiling")


class E258FailClosedConfig(GovernorWorld, unittest.TestCase):
    def test_without_the_block_no_account_writes_the_shared_area(self):
        before = len(self.relay_calls())
        r = self.propose(status=403, target={"kind": "compartment", "id": self.base_cid("shared")})
        self.assertEqual(r["code"], "target_not_writable")
        self.assertEqual(len(self.relay_calls()), before)

    def test_an_invalid_block_refuses_start_up(self):
        for bad in ([A], {}, {"accounts": []}, {"accounts": [A, A]}, {"accounts": [A.upper()]},
                    {"accounts": ["not-a-uuid"]}, {"accounts": [A], "groups": []}, {"accounts": A}, {"accounts": [1]},
                    {"accounts": [str(uuid.uuid4()) for _ in range(65)]}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.make_governor(shared_notes=bad)

    def test_the_sanitized_example_carries_the_shape_and_loads(self):
        shape = EXAMPLE["governor"]["shared_notes"]
        self.assertEqual(set(shape), {"accounts"})
        self.assertTrue(shape["accounts"])
        self.make_governor(shared_notes=shape)

    def test_reserved_name_is_one_closed_list_code(self):
        self.assertEqual(STATUS["reserved_name"], 403)
        self.c.write_event({"op": "propose", "phase": "decision", "decision": "deny", "reason": "reserved_name",
                            "kf_code": "reserved_name"})


class E258Preflight(unittest.TestCase):
    def check(self, gov):
        rep = pf.Report(False)
        pf.check_config(rep, {"governor": gov, "kf": {"broker_url": "http://broker.invalid:8940", "credential_file": "/run/x"},
                              "drivers": [{"type": "kf"}]})
        return rep

    def test_absent_is_a_fail_closed_pass_line(self):
        rep = self.check({"credential_file": pf.TARGET})
        self.assertFalse(rep.failed)
        self.assertTrue([ln for ln in rep.lines if ln[0] == "PASS" and "fail closed" in ln[1]])

    def test_a_valid_block_passes_and_prints_no_account_id(self):
        rep = self.check({"credential_file": pf.TARGET, "shared_notes": {"accounts": [A, B]}})
        self.assertFalse(rep.failed)
        out = io.StringIO()
        with redirect_stdout(out):
            for verdict, name, detail in rep.lines:
                print(verdict, name, detail)
        self.assertNotIn(A, out.getvalue())
        self.assertIn("2 account(s)", out.getvalue())

    def test_an_invalid_block_fails(self):
        for bad in ({"accounts": []}, {"accounts": ["x"]}, {"accounts": [A, A]}, {"accounts": [A], "x": 1}, [A]):
            self.assertTrue(self.check({"credential_file": pf.TARGET, "shared_notes": bad}).failed, repr(bad))


if __name__ == "__main__":
    unittest.main()
