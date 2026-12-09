"""Act B item N2: `relaybrain-import-vault reverse`, the way back, against the fake kf-broker's relay write door over
real HTTP (support/vault_fixture.py) and the in-memory native store.

Proves: a dry run (the default) sends nothing and writes nothing; --apply captures every native note written since the
cut into the area of its compartment through preview + commit only (relay headers, C.10 render, governed links written
back as wikilinks), records each one in the map so a re-run exports nothing twice, updates a note the map holds by
compare-and-set (the broker's own-note and CAS refusals are listed, never forced), lists what it does not export
(retired natively, no relay target, fields the door refuses, documents), and never sends a delete, a retire or
anything but the three write routes.
"""
import datetime
import hashlib
import json
import os
import shutil
import tempfile
import unittest
import uuid

from relaybrain import vault_import, vault_reverse
from relaybrain.drivers import fabric
from support import vault_fixture as vf
from test_vault_import import ATT_PRIV, ATT_TXT, World

CUT = datetime.datetime(2026, 12, 6, 10, 0, 0, tzinfo=datetime.timezone.utc)
AFTER = CUT + datetime.timedelta(hours=1)
ROUTES = {"/v1/capture/preview", "/v1/update/preview", "/v1/write/commit"}


def native_text(title, body, tags=("ops",)):
    return ("---\ntitle: %s\ndate: 2026-12-06T11:00:00Z\nupdated: 2026-12-06T11:00:00Z\ntype: note\ntags: %s\n"
            "visibility: private\nauthority: agent-derived\nconfidence: stated\ncaptured-by: relaybrain/%s\n"
            "owner: %s\nai-first: true\n---\n\n%s\n" % (json.dumps(title), json.dumps(list(tags)), vf.ALICE, vf.ALICE,
                                                       body)).encode("utf-8")


class ReverseTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.addCleanup(self.w.close)
        self.w.run(attachment_ids=[ATT_TXT, ATT_PRIV])
        self.cred = os.path.join(self.w.dir, "kf-write.credential")
        with open(self.cred, "w") as handle:
            handle.write(vf.WRITE_CREDENTIAL)
        self.identity = fabric.IdentityMap(vf.kf_settings(self.w.broker.url, self.w.cred)["identity_map"]).entries
        self.personal = self.w.auth.cid("personal", vf.ALICE)
        self.project = self.w.auth.cid("project", vf.PROJECT)
        self.shared = self.w.auth.ensure_base(self.w.dep, "kf:shared")
        self.requests_before = list(self.w.vault.requests)

    def transport(self):
        return vault_reverse.WriteTransport(self.w.broker.url, self.cred, timeout=5)

    def reverse(self, apply=False, transport=None):
        return vault_reverse.run_reverse(self.w.store, self.w.store, transport or (self.transport() if apply else None),
                                         self.identity, CUT, apply=apply)

    def three_new_notes(self):
        alpha = self.w.store.map[fabric.note_ref("knowledge/shared/alpha.md")]
        link = {"token": "rb:link/" + "f" * 32, "kind": "note", "target": alpha["note_ref"], "cited_revision": "2",
                "anchor_text": "alpha"}
        mine = self.w.store.native_note(self.personal, "Mine after the cut",
                                        native_text("Mine after the cut", "See [alpha](rb:link/%s) again." % ("f" * 32)),
                                        updated_at=AFTER, links=[link],
                                        task="77777777-7777-4777-8777-777777777777")
        proj = self.w.store.native_note(self.project, "Project after the cut",
                                        native_text("Project after the cut", "Project body."), updated_at=AFTER,
                                        authority="human-authored", task="77777777-7777-4777-8777-777777777777")
        shared = self.w.store.native_note(self.shared, "Shared after the cut",
                                          native_text("Shared after the cut", "Shared body."), updated_at=AFTER,
                                          task="77777777-7777-4777-8777-777777777777")
        return mine, proj, shared

    def write_calls(self):
        return [w for w in self.w.vault.writes]

    def test_a_dry_run_sends_nothing_and_writes_nothing(self):
        self.three_new_notes()
        before = dict(self.w.store.map)
        report = self.reverse()
        self.assertTrue(report["dry_run"])
        self.assertEqual((report["counts"]["candidates"], report["counts"]["captured"]), (3, 3))
        self.assertTrue(all(e["written"] is False for e in report["captured"]))
        self.assertEqual(self.w.vault.writes, [])
        self.assertEqual(self.w.vault.requests, self.requests_before)
        self.assertEqual(self.w.store.map, before)

    def test_apply_captures_each_note_into_its_area_and_records_it(self):
        mine, proj, shared = self.three_new_notes()
        report = self.reverse(apply=True)
        self.assertEqual((report["counts"]["captured"], report["counts"]["refused"]), (3, 0), json.dumps(report))
        by_ref = {e["ref"]: e for e in report["captured"]}
        expect = {mine: ("knowledge/users/alice/", "kf:private"), proj: ("knowledge/projects/proj-a/", "kf:project"),
                  shared: ("knowledge/shared/", "kf:shared")}
        for ref, (prefix, category) in expect.items():
            entry = by_ref[ref]
            path = fabric.ref_path(entry["kf_ref"])
            self.assertTrue(path.startswith(prefix), path)
            stored = self.w.vault.notes[path]["text"]
            self.assertEqual(entry["kf_content_sha256"], hashlib.sha256(stored.encode()).hexdigest())
            self.assertIn("captured-by: relaybrain/%s\n" % vf.ALICE, stored)
            m = self.w.store.map[entry["kf_ref"]]
            self.assertEqual((m["note_ref"], m["target_kind"], m["kf_category"], m["kf_content_sha256"],
                              m["native_content_sha256"], m["native_version"]),
                             (ref, "note", category, entry["kf_content_sha256"], self.w.store.heads[ref]["sha256"], 1))
        # the governed link went back as the wikilink it stands for; the native front matter was not sent
        mine_text = self.w.vault.notes[fabric.ref_path(by_ref[mine]["kf_ref"])]["text"]
        self.assertTrue(mine_text.endswith("\n---\n\nSee [[alpha]] again.\n"), mine_text)
        self.assertEqual(mine_text.count("---\n"), 2)
        # headers: the owner Account, one target each, the task only outside the shared area, the authority kept
        heads = {json.loads(json.dumps(w[2])).get("title"): w[1] for w in self.w.vault.writes
                 if w[0] == "/v1/capture/preview"}
        self.assertEqual(heads["Mine after the cut"]["x-kf-relay-actor"], "alice")
        self.assertEqual(heads["Mine after the cut"]["x-kf-task-id"], "77777777-7777-4777-8777-777777777777")
        self.assertEqual(heads["Project after the cut"]["x-kf-relay-project"], vf.PROJECT)
        self.assertEqual(heads["Project after the cut"]["x-kf-relay-authority"], "human-authored")
        self.assertEqual(heads["Shared after the cut"]["x-kf-relay-area"], "shared")
        self.assertNotIn("x-kf-task-id", heads["Shared after the cut"])
        for h in heads.values():
            self.assertEqual(h["x-kf-relay-account"], vf.ALICE)
            uuid.UUID(h["x-kf-relay-decision"])
        # a re-run exports nothing twice
        again = self.reverse(apply=True)
        self.assertEqual((again["counts"]["candidates"], again["counts"]["captured"]), (0, 0))

    def test_a_note_edited_after_its_export_is_updated_by_compare_and_set(self):
        mine, _p, _s = self.three_new_notes()
        first = {e["ref"]: e for e in self.reverse(apply=True)["captured"]}
        path = fabric.ref_path(first[mine]["kf_ref"])
        self.w.store.native_edit(mine, native_text("Mine after the cut", "Edited again."), updated_at=AFTER)
        report = self.reverse(apply=True)
        self.assertEqual((report["counts"]["updated"], report["counts"]["captured"]), (1, 0), json.dumps(report))
        update = [w for w in self.w.vault.writes if w[0] == "/v1/update/preview"][-1][2]
        self.assertEqual((update["path"], update["expected_sha256"], update["new_content"]),
                         (path, first[mine]["kf_content_sha256"], "Edited again.\n"))
        self.assertTrue(self.w.vault.notes[path]["text"].endswith("\n\nEdited again.\n"))
        self.assertEqual(self.w.store.map[first[mine]["kf_ref"]]["native_version"], 2)

    def test_an_imported_fabric_note_edited_natively_is_refused_by_the_own_note_rule_and_listed(self):
        path = "knowledge/shared/gamma.md"
        ref = self.w.store.map[fabric.note_ref(path)]["note_ref"]
        fabric_before = self.w.vault.notes[path]["text"]
        self.w.store.native_edit(ref, b"Gamma edited natively after the cut.\n", updated_at=AFTER)
        report = self.reverse(apply=True)
        self.assertEqual(report["refused"], [{"ref": ref, "step": "preview", "status": 403, "code": "not_own_note"}])
        self.assertEqual(self.w.vault.notes[path]["text"], fabric_before)
        self.assertEqual([w[0] for w in self.w.vault.writes], ["/v1/update/preview"])

    def test_a_fabric_change_meanwhile_is_a_compare_and_set_refusal(self):
        mine, _p, _s = self.three_new_notes()
        first = {e["ref"]: e for e in self.reverse(apply=True)["captured"]}
        path = fabric.ref_path(first[mine]["kf_ref"])
        self.w.vault.put(path, self.w.vault.notes[path]["text"] + "changed in the Fabric\n")
        self.w.store.native_edit(mine, native_text("Mine after the cut", "Edited natively."), updated_at=AFTER)
        report = self.reverse(apply=True)
        self.assertEqual([(r["ref"], r["code"]) for r in report["refused"]], [(mine, "cas_conflict")])
        self.assertTrue(self.w.vault.notes[path]["text"].endswith("changed in the Fabric\n"))

    def test_a_commit_refusal_is_listed_and_records_nothing(self):
        mine, _p, _s = self.three_new_notes()
        self.w.vault.refuse["/v1/write/commit"] = (429, "write_cap")
        before = dict(self.w.store.map)
        report = self.reverse(apply=True)
        self.assertEqual([(r["step"], r["status"], r["code"]) for r in report["refused"]], [("commit", 429, "write_cap")])
        self.assertEqual(len(self.w.store.map), len(before) + 2)

    def test_what_is_not_exported_is_listed(self):
        public = self.w.auth.ensure_base(self.w.dep, "kf:public")
        self.w.auth.rows[("group", "team-a")] = (str(uuid.uuid4()), "group", "team-a", "Team A", "active")
        group = self.w.auth.rows[("group", "team-a")][0]
        retired = self.w.store.native_note(self.shared, "Retired", native_text("Retired", "x"), updated_at=AFTER)
        self.w.store.heads[retired]["tombstoned"] = True
        refs = {
            "no_relay_target_for_this_compartment":
                self.w.store.native_note(public, "Public", native_text("Public", "x"), updated_at=AFTER),
            "no_relay_target_for_group":
                self.w.store.native_note(group, "Group", native_text("Group", "x"), updated_at=AFTER),
            "title_length": self.w.store.native_note(self.shared, "T" * 201, native_text("T", "x"), updated_at=AFTER),
            "tags_pattern": self.w.store.native_note(self.shared, "Tags", native_text("Tags", "x", tags=("Bad Tag",)),
                                                     updated_at=AFTER),
            "body_starts_like_front_matter":
                self.w.store.native_note(self.shared, "Rule", b"---\ntitle: x\n---\n\n---\nrule first\n",
                                         updated_at=AFTER),
            "personal_owner_not_mapped":
                self.w.store.native_note(self.w.auth.cid("personal", vf.BOB), "Not his", native_text("x", "x"),
                                         owner=vf.ALICE, updated_at=AFTER),
            "retired_natively_not_exported": retired,
        }
        before_note = self.w.store.native_note(self.shared, "Before the cut", native_text("Before", "x"),
                                               updated_at=CUT - datetime.timedelta(seconds=1))
        doc = "doc/" + "9" * 32
        self.w.store.documents[doc] = {"sha256": "0" * 64, "tombstoned": False, "review_paused": False,
                                       "media_type": "text/plain", "compartment_id": self.shared, "created_at": AFTER}
        report = self.reverse(apply=True)
        self.assertEqual(report["listed"], {k: [v] for k, v in sorted(refs.items())})
        self.assertEqual(report["documents_not_exported"], [doc])
        self.assertEqual((report["counts"]["captured"], report["counts"]["refused"]), (0, 0))
        self.assertNotIn(before_note, json.dumps(report))
        self.assertEqual(self.w.vault.writes, [])

    def test_never_a_delete_a_retire_or_another_route(self):
        self.three_new_notes()
        self.reverse(apply=True)
        routes = {route for route, _h, _b in self.w.vault.writes}
        self.assertTrue(routes and routes <= ROUTES, routes)
        for _route, _h, body in self.w.vault.writes:
            self.assertNotIn("tombstoned", body)
            self.assertNotIn("fixed_slug", body)
        transport = self.transport()
        n = len(self.w.vault.requests)
        for target, body in (("/v1/attachment/att_x/tombstone/preview", {}), ("/v0/note", {}),
                             ("/v1/update/preview", {"path": "x", "tombstoned": True}),
                             ("/v1/capture/preview", {"fixed_slug": "x"})):
            with self.assertRaises(vault_import.ImportRefused):
                transport(target, body, {})
        self.assertEqual(len(self.w.vault.requests), n)

    def test_the_command_line_rules(self):
        with self.assertRaises(vault_import.ImportRefused):
            vault_reverse.parse_since("2026-12-06 10:00")
        self.assertEqual(vault_reverse.parse_since("2026-12-06T10:00:00Z"), CUT)
        cfg = {"deployment_id": self.w.dep, "write_conninfo_file": "/x", "parity_conninfo_file": "/y", "cas_root": "/z",
               "kf": {"credential_file": "/same", "identity_map": []}}

        class Args:
            since, apply = "2026-12-06T10:00:00Z", True
        with self.assertRaisesRegex(vault_import.ImportRefused, "reverse_credential_file"):
            vault_reverse.cli(cfg, Args)
        with self.assertRaisesRegex(vault_import.ImportRefused, "must not be the read credential"):
            vault_reverse.cli(dict(cfg, reverse_credential_file="/same"), Args)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "c.json")
        with open(path, "w") as handle:
            json.dump(dict(cfg, base_owner_account=vf.BASE_OWNER, reverse_credential_file="relative"), handle)
        with self.assertRaisesRegex(vault_import.ImportRefused, "reverse_credential_file"):
            vault_import.load_config(path)

    def test_the_write_credential_is_never_in_the_report(self):
        self.three_new_notes()
        report = self.reverse(apply=True)
        self.assertNotIn(vf.WRITE_CREDENTIAL, json.dumps(report))
        self.assertEqual(report["format"], "relaybrain-vault-reverse/1")


if __name__ == "__main__":
    unittest.main()
