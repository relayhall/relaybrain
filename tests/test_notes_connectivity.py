"""Pure & VaultNotes tests for /knowledge/notes/list connectivity filter & reader count parity (Task 72ed3810)."""
import hashlib
import json
import time
import unittest
from types import SimpleNamespace

from relaybrain import notes_door
from relaybrain.drivers import fabric
from test_vault_notes import (
    OTHER_DIR,
    OWNER_DIR,
    PX,
    PX_NAME,
    VaultNotesBase,
    fm,
    note_ref,
)


class NotesDoorConnectivityContractTests(unittest.TestCase):
    def test_checked_accepts_connectivity_fields_and_rejects_bad_shapes(self):
        valid = {
            "protocol_version": 2,
            "status": "list",
            "notes": [],
            "truncated": False,
            "totalCount": 5,
            "notesCount": 3,
            "documentsCount": 2,
            "graphPredicateVersion": "v3",
            "reasonBreakdown": {
                "standalone": 2,
                "unresolvedReferences": 1,
                "unavailableTargets": 1,
                "unlinkedImports": 1,
            },
            "retrieval": {"status": "complete", "reasons": []},
        }
        self.assertEqual(notes_door.checked(valid, "list"), valid)

        for bad in (
            dict(valid, totalCount=-1),
            dict(valid, notesCount="3"),
            dict(valid, documentsCount=True),
            dict(valid, graphPredicateVersion="v2"),
            dict(valid, reasonBreakdown={"unknown": 1}),
            dict(valid, reasonBreakdown={"standalone": -1}),
            dict(valid, status="links"),
        ):
            with self.subTest(bad=bad), self.assertRaises(notes_door.AnswerContract):
                notes_door.checked(bad, "list")

    def test_recheck_decrements_counts_when_compartment_revoked_mid_read(self):
        kept_cid = "11111111-1111-4111-8111-111111111111"
        revoked_cid = "22222222-2222-4222-8222-222222222222"
        ans = {
            "protocol_version": 2,
            "status": "list",
            "notes": [
                {"ref": "note/" + "a" * 32, "recordKind": "note", "category": "kf:shared", "compartment": {"id": kept_cid, "label": "S"}},
                {"ref": "doc/" + "b" * 32, "recordKind": "document", "category": "kf:project", "compartment": {"id": revoked_cid, "label": "P"}},
            ],
            "truncated": False,
            "totalCount": 2,
            "notesCount": 1,
            "documentsCount": 1,
            "graphPredicateVersion": "v3",
            "retrieval": {"status": "complete", "reasons": []},
        }

        class _Scope(frozenset):
            owned = frozenset()

        rechecked = notes_door._recheck("list", ans, _Scope([kept_cid]))
        self.assertEqual(len(rechecked["notes"]), 1)
        self.assertEqual(rechecked["totalCount"], 1)
        self.assertEqual(rechecked["notesCount"], 1)
        self.assertEqual(rechecked["documentsCount"], 0)
        self.assertEqual(rechecked["retrieval"], {"status": "partial", "reasons": ["acl-stale"]})


class VaultConnectivityTests(VaultNotesBase):
    """Verify VaultNotes connectivity='unlinked'|'linked'|'all' and count parity with grouped orphanCount."""

    def populate(self):
        b = self.broker
        # 1. Standalone note (no links)
        b.add("knowledge/shared/standalone.md", fm("Standalone Note") + "no links here\n")
        # 2. Outbound + inbound pair (connected)
        b.add("knowledge/shared/outbound.md", fm("Outbound Note") + "[[inbound]]\n")
        b.add("knowledge/shared/inbound.md", fm("Inbound Only") + "plain body\n")
        # 3. Duplicate links to same target (connected once)
        b.add("knowledge/shared/dup-src.md", fm("Duplicate Source") + "[[inbound]] [[inbound]]\n")
        # 4. Self-link only (must remain unlinked)
        b.add("knowledge/shared/self-only.md", fm("Self Link") + "[[self-only]]\n")
        # 5. Link to retired / tombstoned target (target dropped -> remains unlinked)
        b.add("knowledge/shared/retired-target.md", "---\ntitle: Retired Target\ncaptured-by: relaybrain/x\ntombstoned: true\n---\n\nbody\n")
        b.add("knowledge/shared/points-retired.md", fm("Points Retired") + "[[retired-target]]\n")
        # 6. Link to hidden private target (outsider sees source as unlinked; owner sees both connected)
        b.add(OWNER_DIR + "owner-secret.md", fm("Owner Secret") + "private\n")
        b.add("knowledge/shared/points-hidden.md", fm("Points Hidden") + "[[owner-secret]]\n")
        b.add(OTHER_DIR + "other-secret.md", fm("Other Secret") + "other\n")
        # 7. Mixed document record (unlinked document in shared)
        b.add(
            "knowledge/sources/documents/spec-sheet--deadbeef.md",
            "---\ntitle: Spec Sheet\ntype: document\ncaptured-by: relaybrain/ingest\n---\n\n# Spec\n",
        )

    def test_descriptor_and_invalid_connectivity_or_incomplete_index(self):
        self.assertEqual(
            self.s.descriptor()["notes"],
            {"protocol_version": 1, "links": True, "list": True, "connectivityFilter": True},
        )
        for bad in (None, "", "orphan", "UNLINKED", True, 0, ["unlinked"]):
            with self.subTest(bad=bad):
                self.assertEqual(self.call("list", "outsider", status=400, connectivity=bad), {"error": "invalid_request"})
        self.assertEqual(
            self.call("list", "outsider", status=400, group="compartment", connectivity="unlinked"),
            {"error": "invalid_request"},
        )
        # Incomplete index (missing K1W wikilinks) answers not_available_yet for connectivity filter
        incomplete_graph = self.broker.graph()
        for n in incomplete_graph["nodes"]:
            n.pop("wikilinks", None)
            n.pop("wikilinks_truncated", None)
        from relaybrain.drivers import vault_notes as vn
        self.driver.index_keeper.set(vn.VaultIndex(incomplete_graph, time.time()))
        res = self.call("list", "outsider", connectivity="unlinked")
        self.assertEqual(res, {"protocol_version": 2, "status": "refused", "code": "not_available_yet"})

    def test_unlinked_and_linked_match_grouped_orphan_count_and_scope_isolation(self):
        outsider_unlinked = self.call("list", "outsider", order="path", connectivity="unlinked")
        outsider_paths = set(self.paths(outsider_unlinked["notes"]))
        self.assertEqual(
            outsider_paths,
            {
                "knowledge/shared/standalone.md",
                "knowledge/shared/self-only.md",
                "knowledge/shared/points-retired.md",
                "knowledge/shared/points-hidden.md",
                "knowledge/sources/documents/spec-sheet--deadbeef.md",
            },
        )
        self.assertEqual(outsider_unlinked["totalCount"], 5)
        self.assertEqual(outsider_unlinked["notesCount"], 4)
        self.assertEqual(outsider_unlinked["documentsCount"], 1)
        self.assertEqual(outsider_unlinked["graphPredicateVersion"], "v3")
        by_ref = {n["ref"]: n for n in outsider_unlinked["notes"]}
        self.assertEqual(by_ref[note_ref("knowledge/sources/documents/spec-sheet--deadbeef.md")]["recordKind"], "document")
        self.assertEqual(by_ref[note_ref("knowledge/shared/standalone.md")]["recordKind"], "note")

        # Matches grouped list orphanCount exactly
        grouped_outsider = self.call("list", "outsider", group="compartment", order="path")
        self.assertEqual(outsider_unlinked["totalCount"], grouped_outsider["orphanCount"])

        # Linked list excludes all unlinked items and includes inbound/outbound/dup
        outsider_linked = self.call("list", "outsider", order="path", connectivity="linked")
        self.assertEqual(
            set(self.paths(outsider_linked["notes"])),
            {"knowledge/shared/outbound.md", "knowledge/shared/inbound.md", "knowledge/shared/dup-src.md"},
        )
        self.assertEqual(outsider_linked["totalCount"], 3)

        # Owner can read owner-secret, so BOTH points-hidden and owner-secret are connected for owner!
        owner_unlinked = self.call("list", "owner", order="path", connectivity="unlinked")
        owner_paths = set(self.paths(owner_unlinked["notes"]))
        self.assertNotIn("knowledge/shared/points-hidden.md", owner_paths)
        self.assertNotIn(OWNER_DIR + "owner-secret.md", owner_paths)
        self.assertEqual(owner_unlinked["totalCount"], 4)
        grouped_owner = self.call("list", "owner", group="compartment", order="path")
        self.assertEqual(owner_unlinked["totalCount"], grouped_owner["orphanCount"])

    def test_legitimate_link_resolving_both_sides_and_large_project_paging(self):
        b = self.broker
        for path in list(b.notes):
            del b.notes[path]
        # 60 unlinked + 2 soon-to-be-linked notes + 50 connected notes in project PX
        for i in range(60):
            b.add(f"knowledge/projects/px/u{i:02d}.md", fm(f"Unlinked {i:02d}", f"relayhall_project: {PX}\n") + "isolated\n")
        b.add(f"knowledge/projects/px/pair-a.md", fm("Pair A", f"relayhall_project: {PX}\n") + "standalone now\n")
        b.add(f"knowledge/projects/px/pair-b.md", fm("Pair B", f"relayhall_project: {PX}\n") + "standalone now\n")
        b.add(f"knowledge/projects/px/hub.md", fm("Hub", f"relayhall_project: {PX}\n") + "".join(f"[[c{i:02d}]]\n" for i in range(50)))
        for i in range(50):
            b.add(f"knowledge/projects/px/c{i:02d}.md", fm(f"Connected {i:02d}", f"relayhall_project: {PX}\n") + "ok\n")
        self.rebuild()

        # Paginate all unlinked items across pages (62 total)
        seen, after, pages = [], None, 0
        while True:
            more = {"after": after} if after else {}
            res = self.call("list", "member", order="path", connectivity="unlinked", **more)
            pages += 1
            self.assertEqual(res["totalCount"], 62)
            seen.extend(self.paths(res["notes"]))
            if not res["truncated"]:
                break
            after = res["after"]
        self.assertEqual(pages, 3)
        self.assertEqual(len(seen), 62)
        self.assertEqual(len(set(seen)), 62)
        self.assertIn("knowledge/projects/px/pair-a.md", seen)
        self.assertIn("knowledge/projects/px/pair-b.md", seen)
        self.assertEqual(self.call("list", "member", group="compartment")["orphanCount"], 62)

        # Link pair-a -> pair-b: BOTH leave the unlinked list and count drops by 2
        b.add(f"knowledge/projects/px/pair-a.md", fm("Pair A", f"relayhall_project: {PX}\n") + "[[pair-b]]\n")
        self.rebuild()
        after_link, seen2, after = 0, [], None
        while True:
            more = {"after": after} if after else {}
            res = self.call("list", "member", order="path", connectivity="unlinked", **more)
            after_link = res["totalCount"]
            seen2.extend(self.paths(res["notes"]))
            if not res["truncated"]:
                break
            after = res["after"]
        self.assertEqual(after_link, 60)
        self.assertNotIn("knowledge/projects/px/pair-a.md", seen2)
        self.assertNotIn("knowledge/projects/px/pair-b.md", seen2)
        self.assertEqual(self.call("list", "member", group="compartment")["orphanCount"], 60)


if __name__ == "__main__":
    unittest.main()
