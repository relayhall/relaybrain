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
import contextlib
import json
import types
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from starlette.testclient import TestClient

from relaybrain.control import Scope
from relaybrain.drivers import vault_notes
from relaybrain.drivers.fabric import CATEGORIES, note_ref, ref_path
from relaybrain.foundation.postgres import access_release as rel
from relaybrain.foundation.postgres import final_access as fa
from relaybrain.foundation.postgres import native
from relaybrain.foundation.postgres import owner_only
from relaybrain.foundation.postgres.channel_samples import ChannelSamples
from relaybrain.foundation.postgres.protocols import Deployment, PrefilterScope
from relaybrain.security import Guardian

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
    # ---- regression tests for [2086788] (3), (4), (5) -----------------------------------------------------------
    def http_native_nb(self, who, path=CENTRE, **more):
        dep = "00000000-0000-0000-0000-000000000001"
        chain = "00000000-0000-0000-0000-000000000002"
        scope = self.scope(who)
        now = datetime.now(timezone.utc)
        pf = PrefilterScope(dep, "sub-" + who, tuple(scope), 1, 1, 1, 1, now + timedelta(seconds=60), "read")
        samples = ChannelSamples(dep, chain, lambda: None)
        isolated_g = Guardian(None, {"test": self.key.public_key()}, "synthetic-core", "synthetic-source",
                              self.secret, channel_sink=samples)
        deployment = Deployment(dep, "synthetic-core", "synthetic-source")

        @contextlib.contextmanager
        def checkout():
            yield object()

        @contextlib.contextmanager
        def transaction(_conn):
            yield types.SimpleNamespace(execute=lambda *_a, **_kw: None)

        def one(_c, sql, _args=()):
            if "FOR SHARE" in sql:
                return {"id": dep}
            if "SELECT initialized" in sql:
                return {"initialized": True}
            if "encode(digest" in sql:
                return {"sequence": 0, "digest": "a" * 64}
            if "SELECT d.mapping_epoch" in sql:
                return dict(mapping_epoch=1, mapping_version=1, acl_epoch=1, authority_generation=1,
                            denied=False, authority_expires_at=now + timedelta(seconds=60), checked_at=now)
            if "SELECT authority_expires_at" in sql:
                return {"authority_expires_at": now + timedelta(seconds=60), "checked_at": now}
            if " AS fresh" in sql:
                return {"fresh": True}
            raise AssertionError("unexpected SQL: " + sql)

        catalog = {row[0]: (row[1], row[2]) for row in self.driver._active_rows()}
        source = native.Source(
            isolated_g, deployment, chain, checkout, self.tmp.name, [self.driver],
            ["relaybrain:note", *CATEGORIES], rel.ClockBounds(0, 0, 0, 1000, 500000000),
            lambda: True, notes_driver=self.driver,
        )
        try:
            payload = {"protocol_version": 2, "assertion": self.assertion(who),
                       "ref": note_ref(path), "compartment_id": self.cid(path), "filter": FILTER, **more}
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(native, "wire_catalog", lambda _s, ids: {cid: catalog[cid] for cid in ids if cid in catalog}))
                stack.enter_context(mock.patch.object(source, "prefilter", return_value=pf))
                stack.enter_context(mock.patch.object(native, "_transaction", transaction))
                stack.enter_context(mock.patch.object(fa, "_transaction", transaction))
                stack.enter_context(mock.patch.object(fa, "_one", one))
                stack.enter_context(mock.patch.object(fa, "_existing", return_value=None))
                stack.enter_context(mock.patch.object(fa, "resolve_current", return_value=pf))
                stack.enter_context(mock.patch.object(fa, "_head", return_value=None))
                stack.enter_context(mock.patch.object(owner_only, "is_hidden", return_value=False))
                if hasattr(owner_only, "hidden_heads"):
                    stack.enter_context(mock.patch.object(owner_only, "hidden_heads", return_value=frozenset()))
                with TestClient(native.application(source)) as client:
                    response = client.post(
                        "/knowledge/notes/neighbourhood",
                        json=payload,
                        headers={"Authorization": "Bearer " + self.secret},
                    )
            return response.status_code, response.json()
        finally:
            source.dispatch.close()

    def test_all_areas_reader_next_to_curator_with_dangling_link_gets_complete_graph(self):
        self.broker.notes[MOC] = moc_fm(MOC_TITLE) + "- [[centre]]\n- [[beyond]]\n- [[does-not-exist]]\n"
        self.rebuild()
        body, _ = self.native_nb("owner", depth=2)
        self.assertEqual(sorted(self.paths(body["nodes"])), sorted([PLAIN, HUB, XNOTE]))
        self.assertEqual(body["retrieval"], {"status": "complete", "reasons": []})
        self.assertNotIn(note_ref(MOC), json.dumps(body))
        self.assertNotIn(note_ref(BEYOND), json.dumps(body))

        # Drift after index build: the map gains a dangling link post-index -> confirm drops it as ingest-stale, no 403.
        self.broker.notes[MOC] = moc_fm(MOC_TITLE) + "- [[centre]]\n- [[beyond]]\n"
        self.rebuild()
        self.broker.notes[MOC] = moc_fm(MOC_TITLE) + "- [[centre]]\n- [[beyond]]\n- [[post-index-dangling]]\n"
        drifted, _ = self.native_nb("owner", depth=1)
        self.assertEqual(sorted(self.paths(drifted["nodes"])), sorted([PLAIN, HUB, XNOTE]))
        self.assertEqual(drifted["retrieval"], {"status": "partial", "reasons": ["ingest-stale"]})

    def test_stale_note_cache_before_neighbourhood_drops_changed_node_instead_of_403(self):
        fake_clock = [1000.0]
        self.driver._note_clock = lambda: fake_clock[0]
        self.driver._note_cache.clear()
        self.call("list", "owner", order="path")
        self.assertIn(PLAIN, self.driver._note_cache)

        # Broker deletes PLAIN within the 5s note cache TTL; neighbourhood reads uncached (matching hydrate) and
        # degrades cleanly to partial ingest-stale instead of whole-graph 403.
        fake_clock[0] += 1.0
        self.broker.gone.add(PLAIN)
        self.assertIn(PLAIN, self.driver._note_cache)
        body, _ = self.native_nb("outsider")
        self.assertEqual(body["nodes"], [])
        self.assertEqual(body["retrieval"], {"status": "partial", "reasons": ["ingest-stale"]})

    def test_http_door_neighbourhood_curators_dangling_map_and_stale_cache(self):
        # 1. Non-full reader over real Starlette HTTP door (/knowledge/notes/neighbourhood, depth=2)
        status, body = self.http_native_nb("outsider", depth=2)
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "neighbourhood")
        self.assertEqual(body["retrieval"], {"status": "complete", "reasons": []})
        self.assertEqual([x["title"] for x in body["nodes"]], ["Plain"])
        self.assertEqual(len(body["nodes"]), 1)

        # 2. All-areas reader next to a map with a dangling link succeeds over HTTP (no whole-graph 403/content_refused)
        self.broker.notes[MOC] = moc_fm(MOC_TITLE) + "- [[centre]]\n- [[beyond]]\n- [[missing-target]]\n"
        self.rebuild()
        status_owner, body_owner = self.http_native_nb("owner", depth=2)
        self.assertEqual(status_owner, 200)
        self.assertEqual(body_owner["status"], "neighbourhood")
        self.assertEqual(body_owner["retrieval"], {"status": "complete", "reasons": []})
        self.assertEqual(sorted(x["title"] for x in body_owner["nodes"]), sorted([HUB_TITLE, "Plain", PX_NAME + " note"]))

        # 3. Cached note deleted within TTL before HTTP request degrades to partial ingest-stale instead of content_refused
        fake_clock = [2000.0]
        self.driver._note_clock = lambda: fake_clock[0]
        self.driver._note_cache.clear()
        self.call("list", "owner", order="path")
        self.assertIn(PLAIN, self.driver._note_cache)
        fake_clock[0] += 1.0
        self.broker.gone.add(PLAIN)
        status_stale, body_stale = self.http_native_nb("outsider", depth=1)
        self.assertEqual(status_stale, 200)
        self.assertEqual(body_stale["status"], "neighbourhood")
        self.assertEqual(body_stale["nodes"], [])
        self.assertEqual(body_stale["retrieval"], {"status": "partial", "reasons": ["ingest-stale"]})

    def test_mutation_reverting_the_walk_rule_refuses_the_whole_graph(self):
        with mock.patch.object(vault_notes.VaultNotes, "graph_admits", staticmethod(_walk_rule_off)):
            self.assertIn(MOC, self.paths(self.driver_nb("outsider")["nodes"]))   # the walk releases the curator again
            with self.assertRaises(native.ContentRefused):
                self.native_nb("outsider")
        self.native_nb("outsider")                                                  # and the fix answers


if __name__ == "__main__":
    unittest.main()
