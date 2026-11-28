"""Local graph (neighbourhood) for a reader who is not a full reader, through the native door's own path.

The defect (lane l50): the vault notes walk kept neighbouring curator notes (moc-*, hub-*) for a caller who is not a full
reader, and the native door (native.Source._prepare_kf_neighbourhood) then re-read every released node with
fabric.hydrate, whose curator rule lets only a full reader of that note open one. One curator neighbour refused the
WHOLE graph (ContentRefused, HTTP 403 content_refused), although the caller may read the centre note. Links and
backlinks were unaffected (no per-node re-read). The fix: the walk never steps onto a curator note for a non-full reader
(VaultNotes.graph_admits), the same rule the re-read applies; the full reader's graph is unchanged.

Synthetic vault and identities (tests/test_vault_notes.py's broker double and viewers); no PostgreSQL: the native method
is driven with the real KnowledgeFabricDriver (its real hydrate) and a Guardian scope.
"""
import json
import types
import unittest
from unittest import mock

from relaybrain.control import Scope
from relaybrain.drivers import vault_notes
from relaybrain.drivers.fabric import note_ref, ref_path
from relaybrain.foundation.postgres import native

from test_vault_notes import PX, PX_NAME, VaultNotesBase, fm, moc_fm

CENTRE = "knowledge/shared/centre.md"
PLAIN = "knowledge/shared/plain.md"
BEYOND = "knowledge/shared/beyond.md"
MOC = "knowledge/shared/moc-guide.md"
HUB = "knowledge/shared/hubs/hub-topic.md"
XNOTE = "knowledge/projects/xnote.md"
MOC_TITLE, HUB_TITLE = "Guide Concealed", "Hub Concealed Title"
FILTER = {"version": 2, "kinds": ["docs"]}


def _walk_rule_off(_path, _reader_full):
    return True


class _NativeScope(Scope):
    """The Guardian's Scope with the two attributes the native door's re-read uses (the PG authority's names)."""

    @property
    def compartment_ids(self):
        return frozenset(self)

    @property
    def owned_compartment_ids(self):
        return frozenset(self.owned)


class GraphCuratorNeighbourTests(VaultNotesBase):
    def populate(self):
        b = self.broker
        b.add(CENTRE, fm("Centre") + "see [[plain]], [[moc-guide]], [[hub-topic]] and [[xnote]]\n")
        b.add(PLAIN, fm("Plain") + "plain body\n")
        b.add(BEYOND, fm("Beyond") + "reached only through the map\n")
        b.add(MOC, moc_fm(MOC_TITLE) + "- [[centre]]\n- [[beyond]]\n")
        b.add(HUB, fm(HUB_TITLE) + "[[centre]]\n")
        b.add(XNOTE, fm(PX_NAME + " note", "relayhall_project: " + PX + "\n") + "[[centre]]\n")

    # ---- the native door's path ----------------------------------------------------------------------------------
    def scope(self, who):
        a = self.g.verify(self.assertion(who))
        s = self.g.scope(a, "neighbourhood")
        return _NativeScope(s, owned=s.owned)

    def native_nb(self, who, path=CENTRE, **more):
        scope = self.scope(who)
        stub = types.SimpleNamespace(prefilter=lambda _owner: scope, max_document=16777216)
        stub._hydrate_kf_neighbourhood_node = lambda *a: native.Source._hydrate_kf_neighbourhood_node(stub, *a)
        r = {"ref": note_ref(path), "compartment_id": self.cid(path), **more}
        prep = native.Source._prepare_kf_neighbourhood(stub, None, self.driver, r, FILTER, scope)
        return json.loads(prep.body), prep

    def driver_nb(self, who, path=CENTRE, **more):
        r = {"ref": note_ref(path), "compartment_id": self.cid(path), **more}
        result, _refs = self.driver.notes.neighbourhood(r, self.scope(who), FILTER)
        return result

    # ---- red first: a readable centre with curator neighbours ----------------------------------------------------
    def test_a_non_full_reader_gets_the_graph_of_a_readable_note_with_curator_neighbours(self):
        self.assertEqual(self.get(CENTRE, "outsider")["status"], "content")      # the centre is readable
        self.assertEqual(self.get(MOC, "outsider")["status"], "refused")         # the curator notes are not
        self.assertEqual(self.get(HUB, "outsider")["status"], "refused")
        body, prep = self.native_nb("outsider")
        self.assertEqual(self.paths(body["nodes"]), [PLAIN])
        self.assertEqual(body["retrieval"], {"status": "complete", "reasons": []})
        self.assertEqual([h.reference for h in prep.external_heads], [note_ref(CENTRE), note_ref(PLAIN)])
        member, _ = self.native_nb("member")                                       # reads project X: not a full reader
        self.assertEqual(sorted(self.paths(member["nodes"])), sorted([PLAIN, XNOTE]))

    def test_depth_two_never_steps_through_a_curator_note_for_a_non_full_reader(self):
        body, _ = self.native_nb("outsider", depth=2)
        self.assertEqual(self.paths(body["nodes"]), [PLAIN])
        self.assertNotIn(note_ref(BEYOND), json.dumps(body))

    # ---- controls ------------------------------------------------------------------------------------------------
    def test_the_full_reader_graph_is_unchanged(self):
        body, _ = self.native_nb("owner")
        self.assertEqual(sorted(self.paths(body["nodes"])), sorted([PLAIN, MOC, HUB, XNOTE]))
        titles = {ref_path(x["ref"]): x["title"] for x in body["nodes"]}
        self.assertEqual((titles[MOC], titles[HUB]), ("MOC: " + MOC_TITLE, HUB_TITLE))
        deep, _ = self.native_nb("owner", depth=2)
        self.assertIn(BEYOND, self.paths(deep["nodes"]))
        # Byte-identical with the walk rule switched off: the rule never applies to a full reader.
        for depth in (1, 2):
            fixed = json.dumps(self.driver_nb("owner", depth=depth), sort_keys=True)
            with mock.patch.object(vault_notes.VaultNotes, "graph_admits", staticmethod(_walk_rule_off)):
                reverted = json.dumps(self.driver_nb("owner", depth=depth), sort_keys=True)
            self.assertEqual(fixed, reverted)

    def test_a_neighbour_the_reader_cannot_read_is_never_revealed(self):
        first, _ = self.native_nb("outsider")
        text = json.dumps(first)
        for leak in (note_ref(XNOTE), PX_NAME, note_ref(MOC), note_ref(HUB), MOC_TITLE, HUB_TITLE, "Topic hub"):
            self.assertNotIn(leak, text)
        del self.broker.notes[XNOTE]                                             # hidden vs absent: the same bytes
        self.rebuild()
        second, _ = self.native_nb("outsider")
        self.assertEqual(first, second)

    def test_links_and_backlinks_are_unchanged(self):
        links = self.links(CENTRE, "outsider")
        self.assertEqual(self.paths(links["links"]), [PLAIN, MOC, HUB])
        by = {ref_path(x["ref"]): x for x in links["links"]}
        self.assertEqual(by[HUB]["title"], "Topic hub")
        self.assertNotIn("raw", by[MOC])
        self.assertNotIn("raw", by[HUB])
        back = self.call("backlinks", "outsider", ref=note_ref(CENTRE), compartment_id=self.cid(CENTRE))
        self.assertEqual(self.paths(back["backlinks"]), [HUB, MOC])
        self.assertEqual([x["title"] for x in back["backlinks"] if ref_path(x["ref"]) == HUB], ["Topic hub"])
        self.assertNotIn(PX_NAME, json.dumps([links, back]))

    # ---- mutation control: reverting the fix brings the whole-graph refusal back -------------------------------
    def test_mutation_reverting_the_walk_rule_refuses_the_whole_graph(self):
        with mock.patch.object(vault_notes.VaultNotes, "graph_admits", staticmethod(_walk_rule_off)):
            self.assertIn(MOC, self.paths(self.driver_nb("outsider")["nodes"]))   # the walk releases the curator again
            with self.assertRaises(native.ContentRefused):
                self.native_nb("outsider")
        self.native_nb("outsider")                                                  # and the fix answers


if __name__ == "__main__":
    unittest.main()
