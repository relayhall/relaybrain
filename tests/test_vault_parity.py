"""Slice S4: the vault import's parity check (design 4.2) against the fake broker and the in-memory native store.

A clean import passes every element; each kind of damage to the native side (a note missing, an extra map row, a note in
another compartment, one changed byte, a missing or wrong link row, an attachment with other bytes or without its G1
hold) and a Fabric change after the import each fail exactly the element that measures it, and the overall RESULT.
The access element (design 4.2 item 4): a store whose owner-only rule does not cover the imported private objects (so a
personal consent would let another Account read them natively), a note readable by other principals after the cut, and
a retired native note each fail it; a personal consent under the store's owner-only rule (owner ruling E1439 (1)), a
group grant on both sides, and an attachment held for review (G1), do not.
scripts/vault_import_mutation_proof.py runs this suite against mutated copies of vault_parity.py and of the importer.
"""
import copy
import json
import os
import shutil
import tempfile
import unittest

from relaybrain.drivers import fabric
from relaybrain import vault_import, vault_parity
from support import vault_fixture as vf
from test_vault_import import ATT_PRIV, ATT_TXT, World


class SearchStore(vf.MemoryStore):
    """The memory store with a keyword search leg over the native bodies (the parity reader's search surface)."""

    def search(self, q, limit=10):
        words = q.lower().split()
        out = [ref for ref, head in sorted(self.heads.items())
               if all(w in self.blobs[head["sha256"]].decode("utf-8").lower() for w in words)]
        return out[:limit]


class ParityTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.addCleanup(self.w.close)
        self.report = self.w.run(attachment_ids=[ATT_TXT, ATT_PRIV])

    def parity(self, questions=None, report=None):
        source = self.w.source(allow_search=True)
        try:
            return vault_parity.run_parity(source, self.w.store, report or self.report, questions=questions)
        finally:
            source.driver.close()

    def ref(self, path):
        return self.w.store.map[fabric.note_ref(path)]["note_ref"]

    def assert_only(self, result, failing):
        self.assertEqual(result["result"], "FAIL")
        self.assertEqual({e for e in vault_parity.ELEMENTS if result["elements"][e]["status"] != "PASS"}, set(failing))

    def test_a_clean_import_passes_every_element(self):
        result = self.parity()
        self.assertEqual(result["result"], "PASS", vault_parity.render_text(result))
        e = result["elements"]
        self.assertEqual(e["counts"]["fabric_total"], e["counts"]["native_total"])
        self.assertEqual(e["counts"]["fabric_total"], 7)
        self.assertEqual(e["content"]["pairs"], 7)
        self.assertGreater(e["links"]["fabric_edges"], 0)
        self.assertEqual(e["links"]["unresolved_edges"], 1)          # alpha -> old (tombstoned, not imported)
        self.assertEqual((e["attachments"]["mapped"], e["attachments"]["verified"]), (3, 3))
        self.assertEqual(e["search"]["status"], "NOT RUN")

    def test_a_missing_note_fails_counts(self):
        del self.w.store.heads[self.ref("knowledge/shared/gamma.md")]
        result = self.parity()
        self.assert_only(result, {"counts", "access"})
        self.assertEqual(result["elements"]["counts"]["missing"], [fabric.note_ref("knowledge/shared/gamma.md")])

    def test_an_extra_map_row_fails_counts(self):
        self.w.store.map["kf:knowledge/shared/ghost.md"] = dict(self.w.store.map[fabric.note_ref("knowledge/shared/gamma.md")])
        self.assert_only(self.parity(), {"counts"})

    def test_a_note_in_another_compartment_fails_counts(self):
        self.w.store.notes[self.ref("knowledge/shared/gamma.md")]["compartment_id"] = self.w.auth.cid("project", vf.PROJECT)
        result = self.parity()
        self.assert_only(result, {"counts", "access"})
        self.assertEqual(result["elements"]["counts"]["compartment_mismatch"],
                         [fabric.note_ref("knowledge/shared/gamma.md")])

    def test_one_changed_byte_fails_content(self):
        ref = self.ref("knowledge/shared/gamma.md")
        head = self.w.store.heads[ref]
        raw = self.w.store.blobs[head["sha256"]].replace(b"Gamma", b"Gamme")
        head["sha256"] = self.w.store._put(raw)
        result = self.parity()
        self.assert_only(result, {"content"})
        self.assertEqual(result["elements"]["content"]["mismatched"], [fabric.note_ref("knowledge/shared/gamma.md")])

    def test_a_fabric_change_after_the_import_fails_content(self):
        self.w.vault.put("knowledge/shared/gamma.md", "Gamma changed after the import.\n")
        self.assert_only(self.parity(), {"content"})

    def test_a_missing_link_row_fails_links_and_content(self):
        ref = self.ref("knowledge/shared/alpha.md")
        rows = self.w.store.links[(ref, 2)]
        rows[:] = [r for r in rows if r["anchor_text"] != "beta"]
        self.assert_only(self.parity(), {"links", "content"})

    def test_a_link_row_to_the_wrong_note_fails_links(self):
        ref = self.ref("knowledge/shared/alpha.md")
        for row in self.w.store.links[(ref, 2)]:
            if row["anchor_text"] == "beta":
                row["target"] = self.ref("knowledge/shared/gamma.md")
        result = self.parity()
        self.assert_only(result, {"links"})
        self.assertEqual(result["elements"]["links"]["mismatched"], [fabric.note_ref("knowledge/shared/alpha.md")])

    def test_a_dropped_link_conversion_fails_links_only(self):
        """The body kept [[beta]] as text but the Fabric graph links alpha -> beta: links fail, content holds."""
        ref = self.ref("knowledge/shared/alpha.md")
        head = self.w.store.heads[ref]
        tok = vault_import.link_token(ref, "beta")
        raw = self.w.store.blobs[head["sha256"]].replace(("[beta](%s)" % tok).encode(), b"[[beta]]")
        head["sha256"] = self.w.store._put(raw)
        rows = self.w.store.links[(ref, 2)]
        rows[:] = [r for r in rows if r["anchor_text"] != "beta"]
        self.assert_only(self.parity(), {"links"})

    def test_self_wikilink_imports_cleanly_and_passes_parity(self):
        """Real kf-broker /v0/stats/linkgraph omits self-edges; importer skips self-edges so content & links pass."""
        w = World()
        self.addCleanup(w.close)
        w.vault.put("knowledge/shared/selfie.md",
                    "---\ntitle: Selfie\n---\nLoop [[selfie]] and [[beta]].\n")
        orig_graph = w.vault.graph
        def broker_graph_no_self_edges():
            g = orig_graph()
            g["edges"] = [e for e in g["edges"] if e["from"] != e["to"]]
            return g
        w.vault.graph = broker_graph_no_self_edges
        report = w.run(attachment_ids=[ATT_TXT, ATT_PRIV])
        self.assertNotIn(fabric.note_ref("knowledge/shared/selfie.md"), report["unresolved_links"])
        body = w.body("knowledge/shared/selfie.md")
        self.assertIn("[[selfie]]", body)
        selfie_ref = w.store.map[fabric.note_ref("knowledge/shared/selfie.md")]["note_ref"]
        self.assertEqual({r["anchor_text"] for r in w.store.links[(selfie_ref, 2)]}, {"beta"})
        source = w.source(allow_search=True)
        try:
            result = vault_parity.run_parity(source, w.store, report)
        finally:
            source.driver.close()
        self.assertEqual(result["result"], "PASS", vault_parity.render_text(result))

    def test_an_attachment_with_other_bytes_fails_attachments(self):
        doc = self.w.store.documents[self.w.store.map["kf:attachment/" + ATT_TXT]["note_ref"]]
        doc["sha256"] = "0" * 64
        self.assert_only(self.parity(), {"attachments"})

    def test_a_fabric_attachment_change_fails_attachments(self):
        self.w.vault.put_attachment(ATT_TXT, b"other bytes under the same record id\n", media_type="text/plain")
        self.assert_only(self.parity(), {"attachments"})

    def test_an_attachment_without_its_g1_hold_fails_attachments(self):
        doc = self.w.store.documents[self.w.store.map["kf:attachment/" + "att_" + "a" * 26]["note_ref"]]
        doc["review_paused"] = False
        self.assert_only(self.parity(), {"attachments"})

    def test_a_listed_exclusion_is_subtracted_and_counted(self):
        report = copy.deepcopy(self.report)
        future = fabric.note_ref("knowledge/shared/future.md")      # no note links to it
        report["excluded"].setdefault("operator_hold", []).append(future)
        del self.w.store.map[future]
        result = self.parity(report=report)
        self.assertEqual(result["result"], "PASS", vault_parity.render_text(result))
        self.assertEqual(result["elements"]["counts"]["fabric_total"], 6)

    def test_the_search_leg_is_advisory(self):
        w = World()
        self.addCleanup(w.close)
        w.store = SearchStore(w.dep, session="66666666-6666-4666-8666-666666666666", authority=w.auth)
        w.store.search_enabled = True
        w.run()
        questions = [{"id": "q1", "q": "gamma", "expect": [fabric.note_ref("knowledge/shared/gamma.md")]},
                     {"id": "q2", "q": "project note", "expect": [fabric.note_ref("knowledge/sources/tagged.md")]}]
        source = w.source(allow_search=True)
        try:
            result = vault_parity.run_parity(source, w.store, self.report_of(w), questions=questions)
        finally:
            source.driver.close()
        s = result["elements"]["search"]
        self.assertEqual((s["status"], s["questions"]), ("ADVISORY PASS", 2))
        self.assertEqual((s["fabric_recall_at_10"], s["native_recall_at_10"]), (1.0, 1.0))
        self.assertEqual(result["result"], "PASS")
        self.assertIn(("POST", "/v0/search"), w.vault.requests)

    def report_of(self, w):
        return {"format": vault_import.REPORT_FORMAT, "excluded": {}, "conflicts": [], "refused_links": [],
                "attachments": {"excluded": {}, "derived_not_mapped": []}}

    def test_report_format_and_text(self):
        result = self.parity()
        self.assertEqual(result["format"], "relaybrain-vault-parity/1")
        self.assertEqual(set(result["elements"]), {"counts", "content", "links", "attachments", "access", "search"})
        text = vault_parity.render_text(result).splitlines()
        self.assertEqual([line.split()[0] for line in text[2:]],
                         ["counts", "content", "links", "attachments", "access", "search", "RESULT"])
        self.assertTrue(text[2].startswith("counts       PASS fabric 7  native 7"))
        self.assertEqual(text[-1], "RESULT PASS")
        json.dumps(result)

    def test_question_set_shape(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "q.jsonl")
        with open(path, "w") as handle:
            handle.write(json.dumps({"id": "a", "q": "x", "expect": ["kf:knowledge/shared/a.md"]}) + "\n\n")
            handle.write(json.dumps({"id": "b", "q": "y", "expect": ["kf:knowledge/shared/b.md"],
                                     "origin": "board", "meaning_only": True}) + "\n")
        self.assertEqual(len(vault_parity.load_questions(path)), 2)
        for bad in ({"id": "a", "q": "x", "expect": []}, {"id": "a", "q": "x", "expect": ["note/x"]},
                    {"id": "a", "q": "x", "expect": ["kf:a"], "origin": "other"},
                    {"id": "a", "q": "x", "expect": ["kf:a"], "meaning_only": "yes"},
                    {"id": "a", "q": "x", "expect": ["kf:a"], "more": 1}):
            with open(path, "w") as handle:
                handle.write(json.dumps(bad) + "\n")
            with self.assertRaises(vault_import.ImportRefused):
                vault_parity.load_questions(path)

    # ---- access (design 4.2 item 4)
    def test_access_a_clean_import_has_equal_readers_per_item_and_per_account(self):
        a = self.parity()["elements"]["access"]
        self.assertEqual(a["status"], "PASS", json.dumps(a, indent=1))
        self.assertEqual(a["mismatched"], [])
        self.assertEqual(a["items"], 7 + 2)                     # 7 notes, 2 attachments (the PDF is held, G1)
        self.assertEqual(a["held_g1"], ["kf:attachment/" + "att_" + "a" * 26])
        per = {row["account"]: (row["readable_before"], row["readable_after"]) for row in a["accounts"]["per_account"]}
        # Alice: 5 shared/base notes + the tagged project note + her private note + 2 attachments; Bob: the base ones
        self.assertEqual(per, {vf.ALICE: (9, 9), vf.BOB: (6, 6)})
        self.assertEqual((a["accounts"]["total"], a["accounts"]["checked"], a["accounts"]["sampled"]), (2, 2, False))
        priv = self.w.auth.cid("personal", vf.ALICE)
        row = next(r for r in a["by_compartment"] if r["compartment"] == priv)
        self.assertEqual((row["kind"], row["items"], row["readers_before"], row["readers_after"]),
                         ("personal", 2, ["user:" + vf.ALICE], ["user:" + vf.ALICE]))

    def test_access_a_personal_consent_keeps_the_imported_private_items_owner_only(self):
        """E1439 (1): the Fabric releases a knowledge/users/ note from its owner's own scope only; natively the store's
        owner-only rule keeps every imported object of a personal compartment so, a consent notwithstanding."""
        self.w.auth.grants[self.w.auth.cid("personal", vf.ALICE)] = {"user:" + vf.BOB}
        a = self.parity()["elements"]["access"]
        self.assertEqual((a["status"], a["mismatched"]), ("PASS", []), json.dumps(a, indent=1))
        per = {r["account"]: (r["readable_before"], r["readable_after"]) for r in a["accounts"]["per_account"]}
        self.assertEqual(per[vf.BOB], (6, 6))

    def test_access_a_store_without_the_owner_only_rule_widens_under_a_consent(self):
        """The store's answer decides AFTER: one that treats the imported private objects as native (the owner-only
        rule absent) lets a consent widen them, and the element fails on exactly those."""
        self.w.store.owner_only_refs = lambda refs: set()
        self.w.auth.grants[self.w.auth.cid("personal", vf.ALICE)] = {"user:" + vf.BOB}
        result = self.parity()
        self.assert_only(result, {"access"})
        bad = {m["kf_ref"]: m for m in result["elements"]["access"]["mismatched"]}
        self.assertEqual(set(bad), {fabric.note_ref("knowledge/users/alice/private.md"), "kf:attachment/" + ATT_PRIV})
        for m in bad.values():
            self.assertEqual((m["only_before"], m["only_after"]), ([], ["user:" + vf.BOB]))
        per = {r["account"]: (r["readable_before"], r["readable_after"])
               for r in result["elements"]["access"]["accounts"]["per_account"]}
        self.assertEqual(per[vf.BOB], (6, 8))

    def test_access_a_note_readable_by_other_principals_after_the_cut_fails(self):
        """The tagged project note sits natively in a base compartment that every principal reads: the item names the
        principals it gained."""
        project = self.w.auth.cid("project", vf.PROJECT)
        other = self.w.auth.ensure_base(self.w.dep, "kf:projects")       # an active base: everyone reads it
        tagged = self.ref("knowledge/sources/tagged.md")
        self.w.store.notes[tagged]["compartment_id"] = other
        result = self.parity()
        self.assertEqual(result["elements"]["access"]["status"], "FAIL")
        m = result["elements"]["access"]["mismatched"]
        self.assertEqual([(x["kf_ref"], x["compartment"], x["only_before"], x["only_after"]) for x in m],
                         [(fabric.note_ref("knowledge/sources/tagged.md"), project, ["user:" + vf.ALICE], ["*"])])

    def test_access_a_retired_native_note_fails(self):
        self.w.store.heads[self.ref("knowledge/shared/beta.md")]["tombstoned"] = True
        result = self.parity()
        self.assertEqual(result["elements"]["access"]["status"], "FAIL")
        self.assertEqual([(m["kf_ref"], m["only_before"], m["only_after"])
                          for m in result["elements"]["access"]["mismatched"]],
                         [(fabric.note_ref("knowledge/shared/beta.md"), ["*"], [])])

    def test_access_group_grants_compare_as_group_principals(self):
        project = self.w.auth.cid("project", vf.PROJECT)
        self.w.auth.grants[project] = {"user:" + vf.ALICE, "group:team-a"}
        a = self.parity()["elements"]["access"]
        self.assertEqual(a["status"], "PASS")
        row = next(r for r in a["by_compartment"] if r["compartment"] == project)
        self.assertEqual(row["readers_after"], ["group:team-a", "user:" + vf.ALICE])

    def test_access_an_inactive_principal_reads_nothing_on_either_side(self):
        self.w.auth.accounts = {vf.BOB}
        a = self.parity()["elements"]["access"]
        self.assertEqual((a["status"], a["accounts"]["total"]), ("PASS", 1))
        priv = next(r for r in a["by_compartment"] if r["compartment"] == self.w.auth.cid("personal", vf.ALICE))
        self.assertEqual((priv["readers_before"], priv["readers_after"]), ([], []))

    def test_access_the_item_reader_rule(self):
        comps = {"p": {"kind": "personal", "stable_id": "A", "state": "active", "readers": ["user:A", "user:B"]},
                 "b": {"kind": "base", "stable_id": "kf:shared", "state": "active", "readers": []},
                 "x": {"kind": "project", "stable_id": "P", "state": "disabled", "readers": ["user:A"]},
                 "o": {"kind": "personal", "stable_id": "C", "state": "active", "readers": ["user:A"]}}
        r = vault_parity.item_readers
        self.assertEqual(r(comps, "p", False), {"user:A", "user:B"})
        self.assertEqual(r(comps, "p", True), {"user:A"})
        self.assertEqual(r(comps, "o", True), set())              # the owner lost its own read grant
        self.assertEqual(r(comps, "b", False), {"*"})
        self.assertEqual(r(comps, "x", False), set())
        self.assertEqual(r(comps, "missing", False), set())
        self.assertEqual(r(comps, None, False), set())

    def test_access_accounts_are_sampled_above_fifty(self):
        self.w.auth.accounts = {vf.ALICE, vf.BOB} | {"%08d-0000-4000-8000-000000000000" % i for i in range(60)}
        a = self.parity()["elements"]["access"]["accounts"]
        self.assertEqual((a["total"], a["checked"], a["sampled"]), (62, 50, True))

    # ---- the ref-map export (S3 gate input)
    def test_the_ref_map_export_names_refs_categories_and_digests_only(self):
        doc = vault_parity.export_ref_map(self.w.store)
        self.assertEqual(doc["format"], "relaybrain-ref-map-export/1")
        self.assertEqual(doc["deployment_id"], self.w.dep)
        rows = {r["kf_ref"]: r for r in doc["rows"]}
        self.assertEqual(set(rows), set(self.w.store.map))
        self.assertEqual([r["kf_ref"] for r in doc["rows"]], sorted(rows))
        for kf_ref, row in rows.items():
            m = self.w.store.map[kf_ref]
            self.assertEqual(set(row), {"kf_ref", "note_ref", "target_kind", "kf_category", "kf_content_sha256",
                                        "native_content_sha256", "native_moved"})
            self.assertEqual((row["note_ref"], row["target_kind"], row["kf_category"], row["kf_content_sha256"],
                              row["native_content_sha256"], row["native_moved"]),
                             (m["note_ref"], m["target_kind"], m["kf_category"], m["kf_content_sha256"],
                              m["native_content_sha256"], False))
        self.assertEqual(rows[fabric.note_ref("knowledge/users/alice/private.md")]["kf_category"], "kf:private")
        self.assertEqual(doc["counts"], {"rows": 10, "notes": 7, "documents": 3, "native_retired": 0, "native_moved": 0})
        text = json.dumps(doc)
        for path in ("knowledge/shared/alpha.md",):
            body = self.w.vault.notes[path]["text"]
            self.assertNotIn(body.splitlines()[-1], text)            # no body line leaks into the export

    def test_the_ref_map_export_follows_the_native_head(self):
        gamma = fabric.note_ref("knowledge/shared/gamma.md")
        ref = self.ref("knowledge/shared/gamma.md")
        self.w.store.native_edit(ref, b"Gamma edited natively after the import.\n")
        beta = fabric.note_ref("knowledge/shared/beta.md")
        self.w.store.heads[self.ref("knowledge/shared/beta.md")]["tombstoned"] = True
        rows = {r["kf_ref"]: r for r in vault_parity.export_ref_map(self.w.store)["rows"]}
        self.assertEqual(rows[gamma]["native_content_sha256"], self.w.store.heads[ref]["sha256"])
        self.assertTrue(rows[gamma]["native_moved"])
        self.assertIsNone(rows[beta]["native_content_sha256"])

    def test_the_ref_map_export_is_what_the_s3_gate_loads(self):
        import importlib.util
        gate = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts",
                            "search_quality_gate.py")
        if not os.path.exists(gate):
            self.skipTest("scripts/search_quality_gate.py (S3) is not on this branch")
        spec = importlib.util.spec_from_file_location("search_quality_gate", gate)
        g = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(g)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "ref-map.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(vault_parity.export_ref_map(self.w.store), handle)
        dep, rows = g.load_ref_map(path)
        self.assertEqual((dep, set(rows)), (self.w.dep, set(self.w.store.map)))

    def test_render_back_only_rewrites_tokens_of_the_version(self):
        rows = [{"token": "rb:link/" + "a" * 32, "anchor_text": "x"}]
        text = "[x](rb:link/%s) [y](rb:link/%s) [x](rb:link/%s)" % ("a" * 32, "b" * 32, "a" * 32)
        self.assertEqual(vault_parity.render_back(text, rows), "[[x]] [y](rb:link/%s) [[x]]" % ("b" * 32))

    # ---- D-76: _ANCHOR_UNSAFE links + PgReader idle_in_transaction_session_timeout
    def test_anchor_unsafe_wikilink_passes_and_is_counted(self):
        w = World()
        self.addCleanup(w.close)
        w.vault.put("knowledge/shared/unsafelink.md",
                    "---\ntitle: Unsafe\n---\nSee [[beta|Alias\nnewline]].\n")
        report = w.run(attachment_ids=[ATT_TXT, ATT_PRIV])
        self.assertIn(fabric.note_ref("knowledge/shared/unsafelink.md"), report["unresolved_links"])
        source = w.source(allow_search=True)
        try:
            result = vault_parity.run_parity(source, w.store, report)
        finally:
            source.driver.close()
        self.assertEqual(result["result"], "PASS", vault_parity.render_text(result))
        self.assertEqual(result["elements"]["links"]["anchor_unsafe_skipped"], 1)
        self.assertEqual(result["elements"]["links"]["mismatched"], [])

    def test_bracket_label_wikilink_imports_and_round_trips_with_zero_unsafe_skips(self):
        w = World()
        self.addCleanup(w.close)
        w.vault.put("knowledge/shared/bracketlink.md",
                    "---\ntitle: Bracket\n---\nSee [[beta|Alias [open bracket]].\n")
        report = w.run(attachment_ids=[ATT_TXT, ATT_PRIV])
        self.assertNotIn(fabric.note_ref("knowledge/shared/bracketlink.md"), report["unresolved_links"])
        source = w.source(allow_search=True)
        try:
            result = vault_parity.run_parity(source, w.store, report)
        finally:
            source.driver.close()
        self.assertEqual(result["result"], "PASS", vault_parity.render_text(result))
        self.assertEqual(result["elements"]["links"]["anchor_unsafe_skipped"], 0)
        self.assertEqual(result["elements"]["links"]["mismatched"], [])

    def test_anchor_unsafe_does_not_mask_dropped_safe_link(self):
        w = World()
        self.addCleanup(w.close)
        w.vault.put("knowledge/shared/mixed.md",
                    "---\ntitle: Mixed\n---\n[[beta|Alias\nnewline]] and [[beta]] and [[gamma]].\n")
        report = w.run(attachment_ids=[ATT_TXT, ATT_PRIV])
        ref = w.store.map[fabric.note_ref("knowledge/shared/mixed.md")]["note_ref"]
        # Drop the safe [[beta]] conversion even though an unsafe link to beta is also present: must still FAIL.
        head = w.store.heads[ref]
        tok = vault_import.link_token(ref, "beta")
        raw = w.store.blobs[head["sha256"]].replace(("[beta](%s)" % tok).encode(), b"[[beta]]")
        head["sha256"] = w.store._put(raw)
        rows = w.store.links[(ref, 2)]
        rows[:] = [r for r in rows if r["anchor_text"] != "beta"]
        source = w.source(allow_search=True)
        try:
            result = vault_parity.run_parity(source, w.store, report)
        finally:
            source.driver.close()
        self.assertEqual(result["result"], "FAIL")
        self.assertEqual(result["elements"]["links"]["status"], "FAIL")
        self.assertEqual(result["elements"]["links"]["mismatched"], [fabric.note_ref("knowledge/shared/mixed.md")])

    def test_extra_native_link_still_fails_when_anchor_unsafe_present(self):
        w = World()
        self.addCleanup(w.close)
        w.vault.put("knowledge/shared/unsafelink.md",
                    "---\ntitle: Unsafe\n---\nSee [[beta|Alias [open bracket]].\n")
        report = w.run(attachment_ids=[ATT_TXT, ATT_PRIV])
        ref = w.store.map[fabric.note_ref("knowledge/shared/unsafelink.md")]["note_ref"]
        gamma_ref = w.store.map[fabric.note_ref("knowledge/shared/gamma.md")]["note_ref"]
        ver = w.store.heads[ref]["version"]
        w.store.links.setdefault((ref, ver), []).append(
            {"token": "rb:link/" + "c" * 32, "kind": "note", "target": gamma_ref,
             "cited_revision": "1", "anchor_text": "gamma"})
        source = w.source(allow_search=True)
        try:
            result = vault_parity.run_parity(source, w.store, report)
        finally:
            source.driver.close()
        self.assertEqual(result["result"], "FAIL")
        self.assertEqual(result["elements"]["links"]["status"], "FAIL")
        self.assertEqual(result["elements"]["links"]["mismatched"], [fabric.note_ref("knowledge/shared/unsafelink.md")])

    def test_pg_reader_disables_idle_in_transaction_session_timeout(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        conn_file = os.path.join(d, "parity.conninfo")
        with open(conn_file, "w", encoding="utf-8") as handle:
            handle.write("dbname=relaybrain\n")
        os.chmod(conn_file, 0o600)
        executed = []

        class FakeCursor:
            def fetchone(self):
                return {"ok": 1}
            def fetchall(self):
                return []

        class FakeConn:
            def execute(self, sql, params=()):
                executed.append(sql)
                return FakeCursor()
            def rollback(self):
                pass
            def close(self):
                pass

        reader = vault_parity.PgReader.__new__(vault_parity.PgReader)
        reader.dep = "11111111-1111-4111-8111-111111111111"
        reader.cfg = {"deployment_id": reader.dep, "parity_conninfo_file": conn_file}
        reader._connect = lambda _ci: FakeConn()
        reader.search_enabled = False
        reader._conn = None
        self.addCleanup(reader.close)
        reader.mappings()
        reader.accounts()
        self.assertEqual(executed[:2], [
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY",
            "SET LOCAL idle_in_transaction_session_timeout = 0",
        ])


if __name__ == "__main__":
    unittest.main()
