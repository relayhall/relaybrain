"""Slice S4: the offline vault importer against a fake kf-broker over real HTTP (support/vault_fixture.py).

Proves: enumeration through the broker's read routes only (GET, never a write route), the KF driver's compartment
mapping, pass 1 (Fabric bytes unchanged, original dates, note types), pass 2 (governed links with link rows, code left
alone, unresolvable links listed, more than 200 links refused and listed), tombstones and refusals listed, attachments
(originals become documents; G1 hold for non-personal binaries; derived records not mapped), an idempotent re-run, the
delta mode (one new version per changed note; a native edit is never overwritten), the session rule and dry run.
"""
import datetime
import hashlib
import os
import shutil
import tempfile
import unittest
import uuid

from relaybrain.drivers import fabric
from relaybrain import vault_import
from support import vault_fixture as vf

ATT_PDF = "att_" + "a" * 26
ATT_TXT = "att_" + "b" * 26
ATT_PRIV = "att_" + "c" * 26
DRV = "drv_" + "d" * 26
ATT_GONE = "att_" + "e" * 26
NOW = datetime.datetime(2026, 12, 5, 12, 0, 0, tzinfo=datetime.timezone.utc)


def populate(vault):
    vault.put("knowledge/shared/alpha.md",
              "---\ntitle: \"Alpha\"\ntype: decision\ndate: 2025-03-01T10:00:00Z\nupdated: 2025-04-02\n---\n"
              "# Alpha\nSee [[beta]] and [[Gamma|the gamma note]], not `[[inline]]`, and [[missing note]] and [[old]].\n"
              "```\n[[beta]] in a fence\n```\nFile %s, text %s.\n" % (ATT_PDF, DRV))
    vault.put("knowledge/shared/beta.md", "---\ntitle: Beta\ntype: Decision Record\n---\nBack to [[alpha]].\n")
    vault.put("knowledge/shared/gamma.md", "Gamma has no front matter and no links.\n")
    vault.put("knowledge/shared/hubs/moc-index.md", "---\ntitle: Index\n---\n- [[alpha]]\n- [[beta]]\n")
    vault.put("knowledge/users/alice/private.md", "---\ntitle: Mine\nauthority: human-authored\n---\nAbout [[alpha]].\n")
    vault.put("knowledge/users/carol/unmapped.md", "No identity-map entry for this prefix.\n")
    vault.put("knowledge/shared/old.md", "---\ntitle: Old\n---\nretired\n", tombstoned=True)
    vault.put("knowledge/shared/denied.md", "refused by the broker\n", status=403)
    vault.put("knowledge/sources/tagged.md", "---\ntitle: Tagged\nrelayhall_project: %s\n---\nProject note.\n" % vf.PROJECT)
    vault.put("knowledge/shared/future.md", "---\ntitle: Future\ndate: 2999-01-01\n---\nfrom the future\n")
    vault.put_attachment(ATT_PDF, b"%PDF-1.7 binary", media_type="application/pdf", filename="report.pdf")
    vault.put_attachment(ATT_TXT, b"plain text attachment\n", media_type="text/plain", filename="notes.txt")
    vault.put_attachment(ATT_PRIV, b"%PDF private", scope_dir="knowledge/users/alice/attachments",
                         media_type="application/pdf", filename="mine.pdf")


class World:
    def __init__(self, store_session=True):
        self.vault = vf.FakeVault()
        populate(self.vault)
        self.broker = vf.FakeBroker(self.vault)
        self.dir = tempfile.mkdtemp(prefix="rb-vault-import-")
        self.cred = os.path.join(self.dir, "kf.credential")
        with open(self.cred, "w") as handle:
            handle.write(vf.CREDENTIAL)
        self.dep = str(uuid.uuid4())
        self.auth = vf.FakeAuthority(self.dep)
        self.store = vf.MemoryStore(self.dep, session=str(uuid.uuid4()) if store_session else None, authority=self.auth)

    def source(self, allow_search=False):
        driver = fabric.KnowledgeFabricDriver.from_config(self.auth, self.dep, vf.kf_settings(self.broker.url, self.cred))
        return vault_import.FabricSource(driver, timeout=5, allow_search=allow_search)

    def run(self, **kwargs):
        source = self.source()
        try:
            return vault_import.run_import(source, self.store, base_owner=vf.BASE_OWNER, now=NOW, **kwargs)
        finally:
            source.driver.close()

    def close(self):
        self.broker.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def native(self, path):
        mapping = self.store.map[fabric.note_ref(path)]
        return mapping, self.store.heads[mapping["note_ref"]], self.store.notes[mapping["note_ref"]]

    def body(self, path):
        _m, head, _n = self.native(path)
        return self.store.blobs[head["sha256"]].decode("utf-8")


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.addCleanup(self.w.close)

    def test_reads_only_through_the_brokers_read_routes(self):
        self.w.run(attachment_ids=[ATT_TXT, ATT_PRIV, ATT_GONE])
        methods = {m for m, _p in self.w.vault.requests}
        self.assertEqual(methods, {"GET"})
        routes = {p if not p.startswith("/v1/attachment/") else "/v1/attachment/*" for _m, p in self.w.vault.requests}
        self.assertEqual(routes, {"/v0/stats/linkgraph", "/v0/note", "/v1/attachment/*"})

    def test_the_read_only_transport_refuses_every_other_call(self):
        source = self.w.source()
        try:
            for method, target in (("POST", "/v1/write/commit"), ("POST", "/v1/capture/preview"),
                                   ("POST", "/v0/search"), ("GET", "/v0/stats"), ("PUT", "/v1/attachment/x")):
                with self.assertRaises(vault_import.ImportRefused):
                    source.transport(method, target, None, 1)
        finally:
            source.driver.close()
        self.assertEqual(self.w.vault.requests, [])

    def test_pass_one_creates_every_readable_note_in_the_drivers_compartment(self):
        report = self.w.run()
        created = set(report["created"])
        for path in ("alpha", "beta", "gamma", "hubs/moc-index", "future"):
            self.assertIn(fabric.note_ref("knowledge/shared/%s.md" % path), created)
        self.assertIn(fabric.note_ref("knowledge/users/alice/private.md"), created)
        self.assertIn(fabric.note_ref("knowledge/sources/tagged.md"), created)
        _m, _h, alpha = self.w.native("knowledge/shared/alpha.md")
        self.assertEqual(alpha["compartment_id"], self.w.auth.ensure_base(self.w.dep, "kf:shared"))
        self.assertEqual(alpha["kf_category"], "kf:shared")
        _m, _h, mine = self.w.native("knowledge/users/alice/private.md")
        self.assertEqual(mine["compartment_id"], self.w.auth.cid("personal", vf.ALICE))
        self.assertEqual((mine["owner_account"], mine["authority"], mine["kf_category"]),
                         (vf.ALICE, "human-authored", "kf:private"))
        _m, _h, tagged = self.w.native("knowledge/sources/tagged.md")
        self.assertEqual(tagged["compartment_id"], self.w.auth.cid("project", vf.PROJECT))
        self.assertEqual(tagged["project_id"], vf.PROJECT)
        self.assertEqual(alpha["owner_account"], vf.BASE_OWNER)
        self.assertEqual(alpha["captured_by"], vault_import.IMPORT_CAPTURED_BY)

    def test_exclusions_are_listed_by_kf_ref(self):
        ex = self.w.run()["excluded"]
        self.assertEqual(ex["tombstoned_or_retracted"], [fabric.note_ref("knowledge/shared/old.md")])
        self.assertEqual(ex["broker_403"], [fabric.note_ref("knowledge/shared/denied.md")])
        self.assertEqual(ex["unmapped_private_prefix"], [fabric.note_ref("knowledge/users/carol/unmapped.md")])
        for ref in (r for refs in ex.values() for r in refs):
            self.assertNotIn(ref, self.w.store.map)

    def test_original_dates_types_and_bytes(self):
        self.w.run()
        _m, head, alpha = self.w.native("knowledge/shared/alpha.md")
        self.assertEqual(alpha["created_at"], datetime.datetime(2025, 3, 1, 10, 0, tzinfo=datetime.timezone.utc))
        self.assertEqual(alpha["updated_at"], datetime.datetime(2025, 4, 2, tzinfo=datetime.timezone.utc))
        self.assertEqual(alpha["note_type"], "decision")
        self.assertEqual(head["title"], "Alpha")
        _m, _h, future = self.w.native("knowledge/shared/future.md")
        self.assertEqual(future["created_at"], NOW)      # a date later than the clock is clamped
        _m, _h, beta = self.w.native("knowledge/shared/beta.md")
        self.assertEqual(beta["note_type"], "note")
        _m, _h, moc = self.w.native("knowledge/shared/hubs/moc-index.md")
        self.assertEqual(moc["note_type"], "moc")
        self.assertEqual(self.w.body("knowledge/shared/gamma.md"), self.w.vault.notes["knowledge/shared/gamma.md"]["text"])

    def test_type_normalisation_is_listed(self):
        report = self.w.run()
        self.assertEqual(report["type_normalised"], {fabric.note_ref("knowledge/shared/beta.md"): "decision record"})

    def test_pass_two_writes_governed_links_and_leaves_code_and_unresolved_links_as_text(self):
        report = self.w.run()
        mapping, head, _n = self.w.native("knowledge/shared/alpha.md")
        self.assertEqual(head["version"], 2)
        body = self.w.body("knowledge/shared/alpha.md")
        beta = self.w.store.map[fabric.note_ref("knowledge/shared/beta.md")]["note_ref"]
        gamma = self.w.store.map[fabric.note_ref("knowledge/shared/gamma.md")]["note_ref"]
        tok_beta = vault_import.link_token(mapping["note_ref"], "beta")
        self.assertIn("[beta](%s)" % tok_beta, body)
        self.assertIn("[Gamma|the gamma note](%s)" % vault_import.link_token(mapping["note_ref"], "Gamma|the gamma note"),
                      body)
        self.assertIn("`[[inline]]`", body)
        self.assertIn("```\n[[beta]] in a fence\n```", body)
        self.assertIn("[[missing note]]", body)
        self.assertIn("[[old]]", body)
        rows = {r["anchor_text"]: r for r in self.w.store.links[(mapping["note_ref"], 2)]}
        self.assertEqual(set(rows), {"beta", "Gamma|the gamma note"})
        self.assertEqual((rows["beta"]["target"], rows["beta"]["kind"], rows["beta"]["token"]), (beta, "note", tok_beta))
        self.assertEqual(rows["Gamma|the gamma note"]["target"], gamma)
        self.assertRegex(rows["beta"]["cited_revision"], r"^[1-9][0-9]*$")
        self.assertEqual(sorted(report["unresolved_links"][fabric.note_ref("knowledge/shared/alpha.md")]),
                         ["missing note", "old"])
        _m, gamma_head, _n = self.w.native("knowledge/shared/gamma.md")
        self.assertEqual(gamma_head["version"], 1)     # no links: pass 2 writes nothing

    def test_more_than_two_hundred_links_are_refused_and_listed_never_truncated(self):
        for i in range(201):
            self.w.vault.put("knowledge/shared/t%03d.md" % i, "target %d\n" % i)
        text = "many\n" + "".join("[[t%03d]]\n" % i for i in range(201))
        self.w.vault.put("knowledge/shared/many.md", text)
        report = self.w.run()
        ref = fabric.note_ref("knowledge/shared/many.md")
        self.assertIn(ref, report["refused_links"])
        _m, head, _n = self.w.native("knowledge/shared/many.md")
        self.assertEqual(head["version"], 1)
        self.assertEqual(self.w.body("knowledge/shared/many.md"), text)
        self.assertFalse([k for k in self.w.store.links if k[0] == self.w.store.map[ref]["note_ref"]])

    def test_exactly_two_hundred_links_are_written(self):
        for i in range(200):
            self.w.vault.put("knowledge/shared/u%03d.md" % i, "target %d\n" % i)
        self.w.vault.put("knowledge/shared/full.md", "".join("[[u%03d]]\n" % i for i in range(200)))
        report = self.w.run()
        mapping, head, _n = self.w.native("knowledge/shared/full.md")
        self.assertEqual(head["version"], 2)
        self.assertEqual(len(self.w.store.links[(mapping["note_ref"], 2)]), 200)
        self.assertNotIn(fabric.note_ref("knowledge/shared/full.md"), report["refused_links"])

    def test_attachments_become_documents_with_the_g1_hold(self):
        report = self.w.run(attachment_ids=[ATT_TXT, ATT_PRIV, ATT_GONE])
        docs = {}
        for rid in (ATT_PDF, ATT_TXT, ATT_PRIV):
            mapping = self.w.store.map["kf:attachment/" + rid]
            self.assertEqual((mapping["target_kind"], mapping["kf_category"]), ("document", "kf:attachment"))
            self.assertRegex(mapping["note_ref"], r"^doc/[0-9a-f]{32}$")
            docs[rid] = self.w.store.documents[mapping["note_ref"]]
        self.assertTrue(docs[ATT_PDF]["review_paused"])     # mentioned in alpha, shared, binary: held (G1)
        self.assertFalse(docs[ATT_TXT]["review_paused"])    # text
        self.assertFalse(docs[ATT_PRIV]["review_paused"])   # personal
        self.assertEqual(docs[ATT_PRIV]["owner_account"], vf.ALICE)
        self.assertEqual(docs[ATT_PRIV]["compartment_id"], self.w.auth.cid("personal", vf.ALICE))
        self.assertEqual(docs[ATT_PDF]["created_at"], datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc))
        self.assertEqual(docs[ATT_PDF]["sha256"], hashlib.sha256(b"%PDF-1.7 binary").hexdigest())
        self.assertEqual(report["attachments"]["excluded"], {"broker_404": ["kf:attachment/" + ATT_GONE]})
        self.assertEqual(report["attachments"]["derived_not_mapped"], ["kf:attachment/" + DRV])
        self.assertNotIn("kf:attachment/" + DRV, self.w.store.map)

    def test_a_rerun_is_idempotent(self):
        first = self.w.run(attachment_ids=[ATT_TXT])
        writes, snapshot = self.w.store.writes, dict(self.w.store.map)
        second = self.w.run(attachment_ids=[ATT_TXT])
        self.assertEqual(self.w.store.writes, writes)
        self.assertEqual(self.w.store.map, snapshot)
        self.assertEqual((second["counts"]["created"], second["counts"]["updated"], second["counts"]["conflicts"]),
                         (0, 0, 0))
        self.assertEqual(second["counts"]["unchanged"], first["counts"]["created"])
        self.assertEqual(second["counts"]["attachments_unchanged"], first["counts"]["attachments_created"])

    def test_delta_writes_one_new_version_per_changed_note(self):
        self.w.run()
        before = {k: dict(v) for k, v in self.w.store.map.items()}
        self.w.vault.put("knowledge/shared/beta.md", "---\ntitle: Beta\n---\nBack to [[alpha]], edited.\n")
        self.w.vault.put("knowledge/shared/delta-new.md", "A new note pointing at [[gamma]].\n")
        report = self.w.run()
        beta = fabric.note_ref("knowledge/shared/beta.md")
        self.assertEqual(report["updated"], [beta])
        self.assertEqual(report["created"], [fabric.note_ref("knowledge/shared/delta-new.md")])
        self.assertEqual(self.w.store.map[beta]["native_version"], before[beta]["native_version"] + 1)
        self.assertIn("edited", self.w.body("knowledge/shared/beta.md"))
        for k, v in before.items():
            if k != beta:
                self.assertEqual(self.w.store.map[k], v)

    def test_a_native_edit_is_never_overwritten(self):
        self.w.run()
        mapping, _h, _n = self.w.native("knowledge/shared/gamma.md")
        self.w.store.native_edit(mapping["note_ref"], b"edited in RelayBrain\n")
        self.w.vault.put("knowledge/shared/gamma.md", "Gamma changed in the Fabric too.\n")
        report = self.w.run()
        self.assertEqual(report["conflicts"], [{"kf_ref": fabric.note_ref("knowledge/shared/gamma.md"),
                                                "reason": "native_changed_since_import"}])
        self.assertEqual(self.w.body("knowledge/shared/gamma.md"), "edited in RelayBrain\n")

    def test_a_note_whose_compartment_changed_is_a_conflict(self):
        self.w.vault.put("knowledge/sources/plain.md", "untagged: the sources base area\n")
        self.w.run()
        self.w.vault.put("knowledge/sources/plain.md", "---\nrelayhall_project: %s\n---\nnow tagged\n" % vf.PROJECT)
        report = self.w.run()
        self.assertIn({"kf_ref": fabric.note_ref("knowledge/sources/plain.md"), "reason": "compartment_changed"},
                      report["conflicts"])

    def test_no_session_refuses_to_write(self):
        w = World(store_session=False)
        self.addCleanup(w.close)
        with self.assertRaises(vault_import.ImportRefused):
            w.run()
        self.assertEqual(w.store.writes, 0)
        report = w.run(native_dates=True)
        self.assertGreater(report["counts"]["created"], 0)

    def test_dry_run_writes_nothing(self):
        report = self.w.run(dry_run=True, attachment_ids=[ATT_TXT])
        self.assertEqual(self.w.store.writes, 0)
        self.assertTrue(report["dry_run"])
        self.assertIn(fabric.note_ref("knowledge/shared/alpha.md"), report["created"])
        self.assertEqual(report["counts"]["attachments_created"], 2)

    def test_report_shape(self):
        report = self.w.run()
        self.assertEqual(report["format"], vault_import.REPORT_FORMAT)
        self.assertEqual(set(report), {"format", "deployment", "dry_run", "session", "started", "finished", "counts",
                                       "created", "updated", "excluded", "conflicts", "unresolved_links",
                                       "refused_links", "type_normalised", "attachments"})
        self.assertEqual(report["counts"]["excluded"], sum(len(v) for v in report["excluded"].values()))


class UnitTests(unittest.TestCase):
    def test_link_body_rules(self):
        table = {"a": ("note/" + "1" * 32, 3)}
        text, rows, unresolved, refused = vault_import.link_body("[[a]] [[a]] [[b]] `[[a]]`", "note/" + "f" * 32,
                                                                  table.get)
        tok = vault_import.link_token("note/" + "f" * 32, "a")
        self.assertEqual(text, "[a](%s) [a](%s) [[b]] `[[a]]`" % (tok, tok))
        self.assertEqual(rows, [{"token": tok, "kind": "note", "target": "note/" + "1" * 32, "cited_revision": "3",
                                 "anchor_text": "a"}])
        self.assertEqual((unresolved, refused), (["b"], False))

    def test_an_anchor_the_governed_link_cannot_carry_stays_text(self):
        resolve = {"x\ny": ("note/" + "1" * 32, 1), "z" * 201: ("note/" + "2" * 32, 1)}.get
        text = "[[x\ny]] [[%s]]" % ("z" * 201)
        new, rows, unresolved, _ = vault_import.link_body(text, "note/" + "f" * 32, resolve)
        self.assertEqual((new, rows), (text, []))
        self.assertEqual(len(unresolved), 2)

    def test_bracket_anchor_is_escaped_in_markdown_and_keeps_raw_anchor_text(self):
        own = "note/" + "f" * 32
        t1, t2 = "note/" + "1" * 32, "note/" + "2" * 32
        table = {"beta|Alias [open bracket": (t1, 1), r"a\b|c[d": (t2, 2)}
        text = r"See [[beta|Alias [open bracket]] and [[a\b|c[d]]."
        new, rows, unresolved, refused = vault_import.link_body(text, own, table.get)
        tok1 = vault_import.link_token(own, "beta|Alias [open bracket")
        tok2 = vault_import.link_token(own, r"a\b|c[d")
        self.assertEqual(new, f"See [beta|Alias \\[open bracket]({tok1}) and [a\\\\b|c\\[d]({tok2}).")
        self.assertEqual([r["anchor_text"] for r in rows], ["beta|Alias [open bracket", r"a\b|c[d"])
        self.assertEqual((unresolved, refused), ([], False))

    def test_self_links_stay_wikilink_text_without_link_rows_or_unresolved(self):
        own = "note/" + "f" * 32
        other = "note/" + "1" * 32
        table = {"self": (own, 1), "self|Alias": (own, 1), "other": (other, 3)}
        new, rows, unresolved, refused = vault_import.link_body(
            "See [[self]], [[self|Alias]], and [[other]].\n", own, table.get)
        tok = vault_import.link_token(own, "other")
        self.assertEqual(new, "See [[self]], [[self|Alias]], and [other](%s).\n" % tok)
        self.assertEqual(rows, [{"token": tok, "kind": "note", "target": other, "cited_revision": "3",
                                 "anchor_text": "other"}])
        self.assertEqual((unresolved, refused), ([], False))

    def test_parse_date(self):
        utc = datetime.timezone.utc
        self.assertEqual(vault_import.parse_date("2025-03-01"), datetime.datetime(2025, 3, 1, tzinfo=utc))
        self.assertEqual(vault_import.parse_date("2025-03-01T10:00:00+02:00"), datetime.datetime(2025, 3, 1, 8, tzinfo=utc))
        self.assertEqual(vault_import.parse_date('"2025-03-01 10:30"'), datetime.datetime(2025, 3, 1, 10, 30, tzinfo=utc))
        for bad in ("yesterday", "2025-13-01", "", None, 5):
            self.assertIsNone(vault_import.parse_date(bad))

    def test_note_type_of(self):
        self.assertEqual(vault_import.note_type_of("knowledge/shared/hubs/hub-x.md", {"type": "decision"}), ("moc", None))
        self.assertEqual(vault_import.note_type_of("knowledge/shared/a.md", {"type": "HowTo"}), ("howto", None))
        self.assertEqual(vault_import.note_type_of("knowledge/shared/a.md", {"type": "erased"}), ("note", "erased"))
        self.assertEqual(vault_import.note_type_of("knowledge/shared/a.md", {}), ("note", None))

    def test_config_is_checked(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "c.json")
        good = {"deployment_id": str(uuid.uuid4()), "write_conninfo_file": "/w", "cas_root": "/c", "kf": {},
                "base_owner_account": vf.BASE_OWNER}
        import json
        for bad in (dict(good, extra=1), dict(good, write_conninfo_file="rel"), dict(good, base_owner_account="x"),
                    dict(good, native_search={"conninfo_file": "/n"})):
            with open(path, "w") as handle:
                json.dump(bad, handle)
            with self.assertRaises(vault_import.ImportRefused):
                vault_import.load_config(path)
        with open(path, "w") as handle:
            json.dump(good, handle)
        self.assertEqual(vault_import.load_config(path), good)

    def test_attachment_ids_file(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "ids")
        with open(path, "w") as handle:
            handle.write("%s\n%s\n" % (ATT_PDF, DRV))
        self.assertEqual(vault_import.read_ids(path), [ATT_PDF, DRV])
        with open(path, "w") as handle:
            handle.write("../etc/passwd\n")
        with self.assertRaises(vault_import.ImportRefused):
            vault_import.read_ids(path)


if __name__ == "__main__":
    unittest.main()
