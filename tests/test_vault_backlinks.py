"""Slice G2 of the backlinks and graph design: backlinks per reader, neighbourhood and edges over the complete
wikilink lists (K1W), under the one Guardian. Synthetic vault, synthetic identities.

The broker double (test_vault_notes.Broker) builds its link graph HERE, independently of the code under test, and with
`k1w` on adds slice G1's per-node fields the way the design states the contract: `wikilinks` = every distinct wikilink
body as written, in order of first appearance, after code stripping; `wikilinks_truncated` = False; a retired note and
`_CLAUDE.md` get []. Viewers: OWNER (every project, the full reader), MEMBER (project X), OUTSIDER (no project),
AGENT (project Y only).

What this module proves (design section 3.3 and the reviewer amendments A1 and A3, pending ratification):
- a backlink never reveals a note the reader cannot read: two readers get different pages, and the non-member's
  complete paged answers are byte-identical with and without the hidden notes (shadowing, page boundary, cursors);
- the page limit is applied AFTER the per-reader metadata filter; no total, no count, only `truncated` and a cursor;
- the cursor names only the last source admitted for the reader (A1);
- the read's time limit starts after the index walk (A3);
- the caps at their boundaries (24 per page, depth 2, 25 edge refs, the walk's admitted-visit cut);
- an incomplete index answers not_available_yet before any note read, the same bytes for every reader and note;
- outgoing links and backlinks agree for every readable pair (randomised fixture, member and non-member);
- hostile titles and link text are passed through as data, and no `raw` is ever in a backlink;
- the memory the K1W lists and the inverted name map take on a synthetic 10,000-note graph (printed, bounded).
"""
import json, random, sys, time, tracemalloc, unittest
from unittest import mock

from test_vault_notes import VaultNotesBase, fm, PX, PX_NAME, DOCS, HUBS
from relaybrain.drivers.fabric import note_ref, ref_path
from relaybrain.drivers import vault_notes
from relaybrain import notes_door

NOT_YET = {"protocol_version": 2, "status": "refused", "code": "not_available_yet"}
REFUSED = {"protocol_version": 2, "status": "refused", "code": "refused"}
SHARED = "knowledge/shared/"
# Sources that must be TRULY hidden (the get refuses them too, not only the index metadata) live under the projects
# area: a project-X note there maps to project X; one without a project id is the base projects area, readable by all.
AREA = "knowledge/projects/"


def hidden_fm(title):
    """A note in a shared folder that the index maps to project X: hidden from every non-member."""
    return fm(title, "relayhall_project: " + PX + "\n")


class BacklinksBase(VaultNotesBase):
    CENTRE = SHARED + "centre.md"

    def fresh(self):
        self.broker.notes.clear()
        self.broker.graph_override = None
        self.broker.add(self.CENTRE, fm("Centre") + "centre\n")

    def bl(self, path, who, status=200, **more):
        return self.call("backlinks", who, status=status, ref=note_ref(path), compartment_id=self.cid(path), **more)

    def bl_pages(self, path, who, limit=100, **more):
        out, after = [], None
        for _ in range(limit):
            raw = self.call("backlinks", who, raw=True, ref=note_ref(path), compartment_id=self.cid(path),
                            **more, **({"after": after} if after else {}))
            out.append(raw)
            body = json.loads(raw)
            if body.get("status") != "backlinks" or not body["truncated"]:
                return out
            after = body["after"]
        self.fail("more than %d pages" % limit)

    def released(self, pages, key="backlinks"):
        return [ref_path(x["ref"]) for p in pages for x in json.loads(p)[key]]


# --------------------------------------------------------------------------------------------------------------------
class TwoReadersTests(BacklinksBase):
    """Two readers with different access get different pages; the non-member's pages are byte-identical whether the
    notes it cannot read exist or not, so neither can infer what the other sees."""

    def build(self, hidden_present):
        self.fresh()
        for i in range(30):
            self.broker.add(AREA + "r%02d.md" % (2 * i + 1), fm("Readable %02d" % i) + "[[centre]]\n")
        if hidden_present:
            for i in (0, 10, 24, 26, 48, 58):
                self.broker.add(AREA + "r%02d.md" % i, hidden_fm(PX_NAME + " hidden %d" % i) + "[[centre]]\n")
            self.broker.add("knowledge/projects/xx-plan.md", hidden_fm(PX_NAME + " plan") + "[[centre|" + PX_NAME + "]]\n")
        self.rebuild()

    def test_member_and_outsider_differ_and_the_outsider_cannot_tell(self):
        self.build(True)
        outsider, member = self.bl_pages(self.CENTRE, "outsider"), self.bl_pages(self.CENTRE, "member")
        agent = self.bl_pages(self.CENTRE, "agent")
        self.assertEqual(self.released(outsider), [AREA + "r%02d.md" % (2 * i + 1) for i in range(30)])
        self.assertEqual(len(self.released(member)), 37)
        self.assertNotEqual(outsider, member)
        self.assertEqual(outsider, agent)            # project Y gives nothing here: the same bytes as no project
        for page in outsider:
            self.assertNotIn(PX_NAME, page.decode())
        self.build(False)
        self.assertEqual(outsider, self.bl_pages(self.CENTRE, "outsider"))
        self.assertEqual(self.released(self.bl_pages(self.CENTRE, "member")), self.released(outsider))

    def test_page_sizes_and_no_total_anywhere(self):
        self.build(True)
        pages = [json.loads(p) for p in self.bl_pages(self.CENTRE, "outsider")]
        self.assertEqual([len(p["backlinks"]) for p in pages], [24, 6])
        self.assertEqual(set(pages[0]), {"protocol_version", "status", "start", "backlinks", "truncated", "after", "retrieval"})
        self.assertEqual(set(pages[1]), {"protocol_version", "status", "start", "backlinks", "truncated", "retrieval"})
        for p in pages:
            self.assertIs(type(p["truncated"]), bool)
            self.assertEqual(set(p["start"]), {"ref", "title", "contentKind", "category", "compartment"})
            for entry in p["backlinks"]:
                self.assertEqual(set(entry), {"ref", "title", "contentKind", "category", "compartment"})
        text = json.dumps(pages)
        for word in ('"total"', '"count"', '"hidden"', '"raw"', '"in"', '"out"', '"degree"'):
            self.assertNotIn(word, text)

    def test_the_audit_releases_at_most_25_refs_and_only_released_ones(self):
        self.build(True)
        self.bl_pages(self.CENTRE, "outsider")
        refs = [e["refs"] for e in self.audits() if e.get("kind") == "access" and e.get("decision") == "allow"]
        self.assertTrue(refs)
        for r in refs:
            self.assertLessEqual(len(r), 25)
            self.assertFalse(any("xx-plan" in x for x in r))


class DesignCasesTests(BacklinksBase):
    """The RelayBrain tests the design lists in section 3.3 for backlinks."""
    S = SHARED + "plans.md"
    X = "knowledge/projects/x/roadmap.md"
    R = SHARED + "roadmap.md"

    def roadmap(self, body, hidden_present=True):
        self.fresh()
        self.broker.add(self.R, fm("Shared roadmap") + "shared\n")
        if hidden_present:
            self.broker.add(self.X, fm(PX_NAME + " roadmap", "relayhall_project: " + PX + "\naliases: [Secret Plan]\n") + "x\n")
        self.broker.add(self.S, fm("Plans") + body)
        self.rebuild()

    def test_hidden_source_bytes_identical_with_and_without_it(self):
        self.fresh()
        self.broker.add(SHARED + "b.md", fm("B") + "b\n")
        self.broker.add(SHARED + "a.md", fm("A") + "[[b]]\n")
        self.broker.add("knowledge/projects/x-linker.md", hidden_fm("X linker") + "[[b]]\n")
        self.rebuild()
        with_hidden = self.bl_pages(SHARED + "b.md", "outsider")
        self.assertEqual(len(self.released(self.bl_pages(SHARED + "b.md", "member"))), 2)
        del self.broker.notes["knowledge/projects/x-linker.md"]
        self.rebuild()
        self.assertEqual(with_hidden, self.bl_pages(SHARED + "b.md", "outsider"))
        self.assertEqual(self.released(with_hidden), [SHARED + "a.md"])

    def test_shadowing_per_reader(self):
        # S links [[roadmap]]: for a non-member that is the shared roadmap, for a member the project note.
        self.roadmap("[[roadmap]]\n")
        self.assertEqual(self.released(self.bl_pages(self.R, "outsider")), [self.S])
        self.assertEqual(self.released(self.bl_pages(self.R, "member")), [])
        self.assertEqual(self.released(self.bl_pages(self.X, "member")), [self.S])
        self.assertEqual(self.released(self.bl_pages(self.R, "owner")), [])     # every candidate readable: the broker's
        present = self.bl_pages(self.R, "outsider")
        self.roadmap("[[roadmap]]\n", hidden_present=False)
        self.assertEqual(present, self.bl_pages(self.R, "outsider"))
        self.assertEqual(self.released(self.bl_pages(self.R, "member")), [self.S])

    def test_second_spelling_counts(self):
        # The first spelling names only the hidden note (its alias); the second resolves per reader. K1 kept only the
        # first spelling of the (S, X) edge, so a non-member lost S from the shared roadmap's backlinks.
        self.roadmap("[[Secret Plan]]\nlater [[roadmap]]\n")
        index = self.driver.index_keeper.current()
        self.assertEqual(index.links_of[self.S], ("Secret Plan", "roadmap"))
        self.assertEqual(self.released(self.bl_pages(self.R, "outsider")), [self.S])
        self.assertEqual(self.released(self.bl_pages(self.X, "member")), [self.S])
        self.assertEqual(self.released(self.bl_pages(self.R, "member")), [])

    def test_unresolved_name_is_the_same_as_a_hidden_target(self):
        self.fresh()
        self.broker.add(SHARED + "a.md", fm("A") + "[[nowhere-at-all]] [[centre]]\n")
        self.broker.add(SHARED + "nothing.md", fm("Nothing") + "x\n")
        self.rebuild()
        self.assertEqual(self.released(self.bl_pages(SHARED + "nothing.md", "owner")), [])
        self.assertEqual(self.paths(self.links(SHARED + "a.md", "owner")["links"]), [self.CENTRE])
        self.assertEqual(self.released(self.bl_pages(self.CENTRE, "owner")), [SHARED + "a.md"])

    def test_page_boundary_filter_before_the_limit(self):
        # 30 readable backlinks; 5 hidden and 1 retired candidates inside the first 25 index positions -> 24 + 6.
        self.fresh()
        for i in range(30):
            self.broker.add(AREA + "r%02d.md" % (2 * i + 1), fm("Readable %02d" % i) + "[[centre]]\n")
        hidden = [AREA + "r%02d.md" % (2 * i) for i in (1, 3, 5, 7, 9)]
        for path in hidden:
            self.broker.add(path, hidden_fm(PX_NAME + " hidden") + "[[centre]]\n")
        self.broker.add(AREA + "r22.md", "---\ntitle: Retired\ncaptured-by: relaybrain/x\ntombstoned: true\n---\n\n[[centre]]\n")
        self.rebuild()
        order = sorted(n["path"] for n in self.broker.graph()["nodes"])
        self.assertTrue(all(order.index(p) < 25 for p in hidden + [AREA + "r22.md"]))
        with_hidden = self.bl_pages(self.CENTRE, "outsider")
        self.assertEqual([len(json.loads(p)["backlinks"]) for p in with_hidden], [24, 6])
        self.assertEqual([json.loads(p)["truncated"] for p in with_hidden], [True, False])
        self.assertTrue(all(json.loads(p)["retrieval"]["status"] == "complete" for p in with_hidden))
        for path in hidden + [AREA + "r22.md"]:
            del self.broker.notes[path]
        self.rebuild()
        self.assertEqual(with_hidden, self.bl_pages(self.CENTRE, "outsider"))

    def test_no_replacement_read_and_the_read_bound(self):
        self.fresh()
        for i in range(30):
            self.broker.add(SHARED + "s%02d.md" % i, fm("S %02d" % i) + "[[centre]]\n")
        self.rebuild()
        self.broker.gone.add(SHARED + "s05.md")      # the index says readable; the re-read answers 404
        self.broker.calls.clear()
        body = self.bl(self.CENTRE, "outsider")
        self.assertEqual(len(body["backlinks"]), 23)
        self.assertEqual(body["retrieval"], {"status": "partial", "reasons": ["ingest-stale"]})
        self.assertTrue(body["truncated"])
        self.assertEqual(body["after"], "s:" + note_ref(SHARED + "s23.md"))
        self.assertLessEqual(len(self.note_reads()), 25)
        self.assertNotIn(SHARED + "s24.md", self.note_reads())
        # every re-read on a page refuses: the cursor still advances
        self.broker.gone.update(SHARED + "s%02d.md" % i for i in range(24))
        first = self.bl(self.CENTRE, "outsider")
        self.assertEqual((first["backlinks"], first["truncated"]), ([], True))
        second = self.bl(self.CENTRE, "outsider", after=first["after"])
        self.assertEqual(self.paths(second["backlinks"]), [SHARED + "s%02d.md" % i for i in range(24, 30)])

    def test_read_bound_49_with_document_sources(self):
        self.fresh()
        for i in range(30):
            self.broker.add(DOCS + "d%02d--%08x.md" % (i, i), fm("Doc %02d" % i) + "[[centre]]\n")
        self.rebuild()
        self.broker.calls.clear()
        body = self.bl(self.CENTRE, "outsider")
        self.assertEqual(len(body["backlinks"]), 24)
        reads = self.note_reads()
        self.assertEqual(len(reads), 49)
        self.assertEqual(sum(1 for p in reads if p.endswith("--tombstone.md")), 24)

    def test_a_hub_with_1500_backlinks_pages_in_24s(self):
        self.fresh()
        for i in range(1500):
            self.broker.add(SHARED + "m%04d.md" % i, fm("M %04d" % i) + "[[centre]]\n")
        self.rebuild()
        pages = self.bl_pages(self.CENTRE, "outsider")
        self.assertEqual([len(json.loads(p)["backlinks"]) for p in pages], [24] * 62 + [12])
        self.assertEqual(self.released(pages), [SHARED + "m%04d.md" % i for i in range(1500)])

    def test_start_note_refused_is_the_get_refusal(self):
        self.fresh()
        self.broker.add("knowledge/projects/x-only.md", hidden_fm("X only") + "x\n")
        self.broker.add(SHARED + "a.md", fm("A") + "[[x-only]]\n")
        self.rebuild()
        self.assertEqual(self.bl("knowledge/projects/x-only.md", "outsider"), REFUSED)
        self.assertEqual(self.call("backlinks", "outsider", ref=note_ref(self.CENTRE), compartment_id=self.px), REFUSED)
        self.assertEqual(self.call("backlinks", "outsider", ref=note_ref(SHARED + "no-such.md"),
                                   compartment_id=self.driver.base_ids["shared"]), REFUSED)
        self.assertEqual(self.released(self.bl_pages("knowledge/projects/x-only.md", "member")), [SHARED + "a.md"])

    def test_hub_source_titled_topic_hub_for_a_non_full_reader(self):
        self.fresh()
        self.broker.add(HUBS + "hub-xylo.md", '---\ntitle: "' + PX_NAME + ' hub"\ntype: hub\n---\n\n- [[centre]]\n')
        self.rebuild()
        body = self.bl(self.CENTRE, "outsider")
        self.assertEqual([x["title"] for x in body["backlinks"]], ["Topic hub"])
        self.assertNotIn(PX_NAME, json.dumps(body))
        self.assertEqual([x["title"] for x in self.bl(self.CENTRE, "owner")["backlinks"]], [PX_NAME + " hub"])


class AgreementTests(BacklinksBase):
    """Outgoing links and backlinks agree: for every pair a reader can read, A is a backlink of B exactly when B is an
    outgoing link of A. Randomised (seeded) fixture with shared names, aliases, full paths, second spellings, hidden
    project notes and dangling names; run for a member and a non-member."""

    def build(self, seed):
        rnd = random.Random(seed)
        self.broker.notes.clear()
        shared = [SHARED + "n%02d.md" % i for i in range(18)]
        hidden = ["knowledge/projects/x/n%02d.md" % i for i in (1, 4, 7, 9)] + [SHARED + "zz-x%d.md" % i for i in range(3)]
        names = ["n%02d" % i for i in range(18)] + ["zz-x0", "zz-x1", "zz-x2", "Alias One", "nowhere",
                                                     "knowledge/projects/x/n04", "knowledge/shared/n04", "n07|shown", "n09#Part"]
        for path in shared + hidden:
            body = " ".join("[[%s]]" % rnd.choice(names) for _ in range(rnd.randint(0, 6)))
            extra = "aliases: [Alias One]\n" if path.endswith("n11.md") or path.endswith("zz-x1.md") else ""
            if path in hidden:
                self.broker.add(path, fm(PX_NAME + " " + path[-8:-3], "relayhall_project: " + PX + "\n" + extra) + body + "\n")
            else:
                self.broker.add(path, fm("Note " + path[-7:-3], extra) + body + "\n")
        self.rebuild()
        return shared + hidden

    def all_pages(self, op, path, who):
        out, after = [], None
        for _ in range(20):
            body = self.call(op, who, ref=note_ref(path), compartment_id=self.cid(path), **({"after": after} if after else {}))
            out.append(body)
            if body.get("status") != op or not body["truncated"]:
                return out
            after = body["after"]

    def test_outgoing_and_backlinks_agree(self):
        for seed in range(6):
            paths = self.build(seed)
            for who in ("member", "outsider"):
                with self.subTest(seed=seed, who=who):
                    # the notes this reader may read: what the list releases (index metadata + re-read)
                    readable = {ref_path(x["ref"]) for x in self.call("list", who, order="path")["notes"]}
                    readable |= {ref_path(x["ref"]) for x in self.call("list", who, order="path",
                                 after=json.dumps(["", note_ref(sorted(readable)[-1])]))["notes"]}
                    self.assertGreater(len(readable), 10)
                    out_pairs, back_pairs = set(), set()
                    for a in paths:
                        pages = self.all_pages("links", a, who)
                        if pages[0].get("status") == "links":
                            out_pairs |= {(a, ref_path(x["ref"])) for p in pages for x in p["links"]}
                    for b in paths:
                        pages = self.all_pages("backlinks", b, who)
                        if pages[0].get("status") == "backlinks":
                            back_pairs |= {(ref_path(x["ref"]), b) for p in pages for x in p["backlinks"]}
                    pair = lambda s: {(a, b) for a, b in s if a in readable and b in readable}
                    self.assertTrue(pair(out_pairs))
                    self.assertEqual(pair(out_pairs), pair(back_pairs))
                    # a backlink only ever names a readable source
                    self.assertTrue(all(a in readable for a, _b in back_pairs))
                    if who == "outsider":
                        self.assertFalse(any(p.startswith("knowledge/projects/") or "zz-x" in p
                                             for both in back_pairs for p in both))
                    # the same relation feeds edges and the neighbourhood's linked / backlinked flags
                    held = sorted(readable)[:25]
                    edges = self.call("edges", who, refs=[note_ref(p) for p in held])["edges"]
                    self.assertEqual({(ref_path(e["from"]), ref_path(e["to"])) for e in edges},
                                     {(a, b) for a, b in pair(out_pairs) if a in held and b in held})
                    for b in sorted(readable):
                        nodes = [x for p in self.all_pages("neighbourhood", b, who) for x in p["nodes"]]
                        self.assertEqual({ref_path(x["ref"]) for x in nodes if x["backlinked"]},
                                         {a for a, t in pair(back_pairs) if t == b}, b)
                        self.assertEqual({ref_path(x["ref"]) for x in nodes if x["linked"]},
                                         {t for a, t in pair(out_pairs) if a == b}, b)


class CursorTests(BacklinksBase):
    """Reviewer amendment A1 (pending ratification): the cursor names only the last source ADMITTED for the reader on
    the page. Cursors are not sealed here (the core seals them, bound to the handle; design section 3.4); what this
    source must guarantee is that a cursor carries nothing about notes the reader cannot read, and that any cursor
    (another reader's, another note's, a crafted one) answers by its position alone."""

    def build(self, hidden_present, long_hidden=True):
        self.fresh()
        for i in range(40):
            self.broker.add(AREA + "c%02d.md" % i, fm("C %02d" % i) + "[[centre]]\n")
        if hidden_present:
            # hidden sources right after the 24th readable one (between the page end and the lookahead), with long
            # paths: a cursor that named one of them would differ in length
            for n in range(3):
                self.broker.add(AREA + "c23z" + "x" * (40 + n) + ".md", hidden_fm(PX_NAME + " h") + "[[centre]]\n")
            self.broker.add(AREA + "c00a.md", hidden_fm(PX_NAME + " early") + "[[centre]]\n")
        self.rebuild()

    def test_cursor_names_the_last_admitted_source_and_not_a_hidden_one(self):
        self.build(True)
        outsider = self.bl(self.CENTRE, "outsider")
        self.assertEqual(outsider["after"], "s:" + note_ref(AREA + "c23.md"))
        member = self.bl(self.CENTRE, "member")
        self.assertEqual(len(member["after"]), len("s:" + note_ref(AREA + "c22.md")))   # the member's own 24th
        self.build(False)
        again = self.bl(self.CENTRE, "outsider")
        self.assertEqual(json.dumps(outsider), json.dumps(again))
        self.assertEqual(len(outsider["after"]), len(again["after"]))

    def test_two_readers_at_the_same_position_have_cursors_of_the_same_shape(self):
        # Every source is readable by both readers except the hidden ones: at the same position both cursors name the
        # same admitted note, whatever the hidden notes around it.
        self.build(True)
        self.broker.notes = {p: t for p, t in self.broker.notes.items() if "c00a" not in p}
        self.rebuild()
        outsider, agent = self.bl(self.CENTRE, "outsider"), self.bl(self.CENTRE, "agent")
        self.assertEqual(outsider["after"], agent["after"])
        member = self.bl(self.CENTRE, "member")
        for cursor in (outsider["after"], member["after"]):
            self.assertRegex(cursor, r"^s:kf:knowledge/projects/c\d\d\.md$")

    def test_a_cursor_answers_by_position_only(self):
        self.build(True)
        hidden_cursor = "s:" + note_ref(AREA + "c23z" + "x" * 40 + ".md")
        absent_cursor = "s:" + note_ref(AREA + "c23z" + "x" * 39 + "y.md")   # sorts at the same place, no note
        member_cursor = self.bl(self.CENTRE, "member")["after"]
        a = self.call("backlinks", "outsider", raw=True, ref=note_ref(self.CENTRE), compartment_id=self.cid(self.CENTRE),
                      after=hidden_cursor)
        b = self.call("backlinks", "outsider", raw=True, ref=note_ref(self.CENTRE), compartment_id=self.cid(self.CENTRE),
                      after=absent_cursor)
        self.assertEqual(a, b)
        self.assertEqual(self.paths(json.loads(a)["backlinks"]), [AREA + "c%02d.md" % i for i in range(24, 40)])
        # another reader's cursor and another note's cursor: the page after that position, nothing else
        replay = self.bl(self.CENTRE, "outsider", after=member_cursor)
        self.assertTrue(all(p > ref_path(member_cursor[2:]) for p in self.paths(replay["backlinks"])))
        self.assertNotIn(PX_NAME, json.dumps(replay))
        other = self.call("backlinks", "outsider", ref=note_ref(AREA + "c05.md"), compartment_id=self.cid(AREA + "c05.md"),
                          after=hidden_cursor)
        self.assertEqual(other["backlinks"], [])

    def test_non_ascii_and_long_paths_give_an_ascii_cursor_within_the_cores_bound(self):
        # The core relay accepts a source cursor only as printable ASCII of at most 2,048 characters. The cursor is
        # "s:" + the canonical ref (the path percent-encoded as UTF-8): ASCII for any path. A source whose ref is longer
        # than the ref bound (512) can never be read or released, so it is never a candidate (no partial, no cursor).
        self.fresh()
        polish = [AREA + "żółw-gęślą-%02d.md" % i for i in range(26)]
        at_bound = AREA + "l" * (vault_notes.MAX_REF - len("kf:" + AREA) - 3) + ".md"
        over = AREA + "m" * (vault_notes.MAX_REF - len("kf:" + AREA) - 2) + ".md"
        self.assertEqual(len(note_ref(at_bound)), vault_notes.MAX_REF)
        self.assertEqual(len(note_ref(over)), vault_notes.MAX_REF + 1)
        for path in polish + [at_bound, over]:
            self.broker.add(path, fm("Source " + path[-8:-3]) + "[[centre]]\n")
        self.rebuild()
        pages = [json.loads(p) for p in self.bl_pages(self.CENTRE, "outsider")]
        released = [ref_path(x["ref"]) for p in pages for x in p["backlinks"]]
        self.assertEqual(released, sorted([at_bound] + polish))
        self.assertNotIn(over, released)
        self.assertTrue(all(p["retrieval"]["status"] == "complete" for p in pages))
        cursors = [p["after"] for p in pages if "after" in p]
        self.assertEqual(len(cursors), 1)
        for cursor in cursors:
            self.assertTrue(cursor.isascii() and cursor.isprintable() and " " not in cursor, cursor)
            self.assertLessEqual(len(cursor), 2048)
            self.assertEqual(ref_path(cursor[2:]), released[23])          # names the 24th released source
        # a page that ends on the 512-character ref: its cursor is 514 characters and is accepted back
        self.assertEqual(vault_notes.VaultNotes.backlinks_cursor(at_bound), "s:" + note_ref(at_bound))
        nxt = self.bl(self.CENTRE, "outsider", after="s:" + note_ref(at_bound))
        self.assertEqual(self.paths(nxt["backlinks"]), sorted(polish)[:24])
        with self.assertRaises(vault_notes.StoreUnavailable):            # fail closed, never a cut cursor
            vault_notes.VaultNotes.backlinks_cursor(over)

    def test_malformed_cursors_are_invalid_requests_for_everyone(self):
        self.build(True)
        for bad in ("o:3", "s:", "s:kf:", "s:not-a-ref", "1:" + note_ref(self.CENTRE), 7,
                    "s:" + note_ref(AREA + "c01.md") + " "):
            for who in ("outsider", "member"):
                self.call("backlinks", who, status=400, ref=note_ref(self.CENTRE), compartment_id=self.cid(self.CENTRE),
                          after=bad)
        self.call("backlinks", "outsider", status=400, ref=note_ref(self.CENTRE), compartment_id=self.cid(self.CENTRE), depth=1)


class NotAvailableYetTests(BacklinksBase):
    """Until EVERY node carries well-typed K1W fields, backlinks, neighbourhood and edges answer not_available_yet,
    decided before any note read: the same bytes for every reader, a note that exists, one that does not, and a hidden
    one. Links and list keep working (they need only K1)."""
    READERS = ("owner", "member", "outsider", "agent")

    def populate(self):
        self.fresh()
        self.broker.add(SHARED + "a.md", fm("A") + "[[centre]]\n")
        self.broker.add("knowledge/projects/x.md", hidden_fm("X") + "[[centre]]\n")

    def breakages(self):
        def drop(g):
            del g["nodes"][0]["wikilinks"]

        def drop_flag(g):
            del g["nodes"][-1]["wikilinks_truncated"]

        def wrong_type(g):
            g["nodes"][1]["wikilinks"] = "centre"

        def wrong_item(g):
            g["nodes"][1]["wikilinks"] = ["centre", 3]

        def flag_type(g):
            g["nodes"][0]["wikilinks_truncated"] = "false"

        def too_many(g):
            g["nodes"][0]["wikilinks"] = ["n%d" % i for i in range(vault_notes.K1W_MAX_LINKS + 1)]

        def too_long(g):
            g["nodes"][0]["wikilinks"] = ["x" * (vault_notes.K1W_MAX_BODY + 1)]

        def empty_body(g):
            g["nodes"][0]["wikilinks"] = [""]

        def k1_only(g):
            for n in g["nodes"]:
                n.pop("wikilinks", None)
                n.pop("wikilinks_truncated", None)
        return [drop, drop_flag, wrong_type, wrong_item, flag_type, too_many, too_long, empty_body, k1_only]

    def requests(self):
        shared = self.driver.base_ids["shared"]
        out = []
        for path, cid in ((self.CENTRE, shared), (SHARED + "a.md", shared), ("knowledge/projects/x.md", self.px),
                          (SHARED + "no-such.md", shared)):
            out.append(("backlinks", {"ref": note_ref(path), "compartment_id": cid}))
            out.append(("backlinks", {"ref": note_ref(path), "compartment_id": cid, "after": "s:" + note_ref(SHARED + "a.md")}))
            out.append(("neighbourhood", {"ref": note_ref(path), "compartment_id": cid, "depth": 2}))
        out.append(("edges", {"refs": [note_ref(self.CENTRE), note_ref("knowledge/projects/x.md")]}))
        return out

    def test_boundaries_of_the_contract_are_complete(self):
        g = self.broker.graph()
        g["nodes"][0]["wikilinks"] = ["n%d" % i for i in range(vault_notes.K1W_MAX_LINKS)]
        g["nodes"][1]["wikilinks"] = ["x" * vault_notes.K1W_MAX_BODY]
        g["nodes"][1]["wikilinks_truncated"] = True
        self.broker.graph_override = g
        self.rebuild()
        self.assertTrue(self.driver.index_keeper.current().complete)

    def test_an_incomplete_index_answers_not_available_yet_identically(self):
        for breakage in self.breakages():
            with self.subTest(breakage=breakage.__name__):
                g = self.broker.graph()
                breakage(g)
                self.broker.graph_override = g
                self.rebuild()
                index = self.driver.index_keeper.current()
                self.assertTrue(index.k1)
                self.assertFalse(index.complete)
                self.broker.calls.clear()
                got = {self.call(op, who, raw=True, **body) for op, body in self.requests() for who in self.READERS}
                self.assertEqual(len(got), 1)
                self.assertEqual(json.loads(next(iter(got))), NOT_YET)
                self.assertEqual(self.note_reads(), [])
                self.assertEqual(self.links(SHARED + "a.md", "outsider")["status"], "links")
                self.assertEqual(self.call("list", "outsider", order="path")["status"], "list")
                self.broker.graph_override = None

    def test_a_rollback_to_k1_only_turns_the_reads_off_again(self):
        self.assertEqual(self.bl(self.CENTRE, "outsider")["status"], "backlinks")
        self.broker.k1w = False
        self.rebuild()
        self.assertEqual(self.bl(self.CENTRE, "outsider"), NOT_YET)
        self.broker.k1w = True
        self.rebuild()
        self.assertEqual(self.bl(self.CENTRE, "outsider")["status"], "backlinks")


class HostileDataTests(BacklinksBase):
    TITLE = '<script>alert(1)</script> "q" {"a":1} &amp; ' + chr(0x202E) + 'rtl'
    ALIAS = '<img src=x onerror=alert(2)> "} secret-alias-text'

    def populate(self):
        self.fresh()
        self.broker.add(SHARED + "evil.md", fm(self.TITLE) + "[[centre|" + self.ALIAS + "]]\n")
        self.broker.add(SHARED + "evil2.md", fm("Plain") + "[[centre#" + self.ALIAS + "]] [[" + self.ALIAS + "]]\n")

    def test_titles_and_link_text_are_data(self):
        raw = self.call("backlinks", "outsider", raw=True, ref=note_ref(self.CENTRE), compartment_id=self.cid(self.CENTRE))
        body = json.loads(raw)
        listed = {ref_path(x["ref"]): x["title"] for x in self.call("list", "outsider", order="path")["notes"]}
        self.assertEqual(self.paths(body["backlinks"]), [SHARED + "evil.md", SHARED + "evil2.md"])
        for entry in body["backlinks"]:
            self.assertEqual(entry["title"], listed[ref_path(entry["ref"])])   # the same shaping as every other read
            self.assertNotIn("raw", entry)
        self.assertIn("<script>", body["backlinks"][0]["title"])          # passed through as data, not interpreted
        self.assertNotIn("secret-alias-text", raw.decode())
        self.assertNotIn("onerror", raw.decode())
        self.assertEqual(self.driver.index_keeper.current().links_of[SHARED + "evil.md"], ("centre|" + self.ALIAS,))


class CapsTests(BacklinksBase):
    """The caps at their boundaries: 24 per page (24 -> one page, 25 -> 24 + 1), depth 1..2 (3 refused), edges 1..25
    refs (26 refused), and the neighbourhood walk's cut at MAX_WALK_ADMITTED admitted visits, where hidden notes never
    count. The graph view's 150 nodes / 400 edges are the dashboard's caps (slice G5): no read here returns more than
    24 notes or the edges among 25 held refs, so no read returns the whole vault."""

    def sources(self, n, hidden=()):
        self.fresh()
        for i in range(n):
            self.broker.add(AREA + "p%03d.md" % (2 * i + 1), fm("P %03d" % i) + "[[centre]]\n")
        for i in hidden:
            self.broker.add(AREA + "p%03d.md" % (2 * i), hidden_fm(PX_NAME) + "[[centre]]\n")
        self.rebuild()

    def test_page_of_24_and_25(self):
        self.sources(24, hidden=range(30))
        body = self.bl(self.CENTRE, "outsider")
        self.assertEqual((len(body["backlinks"]), body["truncated"], "after" in body), (24, False, False))
        self.sources(25, hidden=range(30))
        pages = [json.loads(p) for p in self.bl_pages(self.CENTRE, "outsider")]
        self.assertEqual([len(p["backlinks"]) for p in pages], [24, 1])

    def test_depth_and_edge_ref_bounds(self):
        self.sources(30)
        for depth in (1, 2):
            self.assertEqual(self.nb(self.CENTRE, "outsider", depth=depth)["status"], "neighbourhood")
        for depth in (0, 3, "2", True):
            self.call("neighbourhood", "outsider", status=400, ref=note_ref(self.CENTRE), compartment_id=self.cid(self.CENTRE), depth=depth)
        refs = [note_ref(self.CENTRE)] + [note_ref(AREA + "p%03d.md" % (2 * i + 1)) for i in range(24)]
        out = self.call("edges", "outsider", refs=refs)
        self.assertEqual(len(out["edges"]), 24)
        extra = refs + [note_ref(AREA + "p%03d.md" % 49)]
        self.call("edges", "outsider", status=400, refs=extra)
        self.call("edges", "outsider", status=400, refs=[])

    def walk(self, hidden_present, n=6):
        self.fresh()
        for i in range(n):
            self.broker.add(AREA + "w%02d.md" % (2 * i + 1), fm("W %02d" % i) + "[[centre]]\n")
        if hidden_present:
            for i in range(n + 2):
                self.broker.add(AREA + "w%02d.md" % (2 * i), hidden_fm(PX_NAME) + "[[centre]]\n")
        self.rebuild()
        return [self.call("neighbourhood", "outsider", raw=True, ref=note_ref(self.CENTRE),
                          compartment_id=self.cid(self.CENTRE), depth=d) for d in (1, 2)]

    def test_walk_cut_at_the_admitted_boundary_and_hidden_notes_never_count(self):
        with mock.patch.object(vault_notes, "MAX_WALK_ADMITTED", 5):
            at = self.walk(True, n=5)
            for raw in at:
                body = json.loads(raw)
                self.assertEqual((len(body["nodes"]), body["retrieval"]["status"]), (5, "complete"))
            over = self.walk(True, n=6)
            for raw in over:
                body = json.loads(raw)
                self.assertEqual(len(body["nodes"]), 5)
                self.assertEqual(body["retrieval"], {"status": "partial", "reasons": ["deadline"]})
            self.assertEqual(over, self.walk(False, n=6))
            self.assertEqual(at, self.walk(False, n=5))


class DeadlineAfterWalkTests(BacklinksBase):
    """Reviewer amendment A3 (pending ratification): the read's time limit starts after the index walk and covers the
    live re-reads only, so a partial answer never depends on how many hidden notes were walked. Many hidden candidates
    sort in front of one visible source; metadata checks of hidden notes are made slow; the deadline is shorter than
    the walk."""
    V = AREA + "zz-visible.md"

    def build(self, hidden_present):
        self.fresh()
        if hidden_present:
            for i in range(40):
                self.broker.add(AREA + "a%02d.md" % i, hidden_fm(PX_NAME) + "[[centre]]\n")
        self.broker.add(self.V, fm("Visible") + "[[centre]]\n")
        self.rebuild()

    def test_many_hidden_candidates_in_front_of_a_visible_one(self):
        real = vault_notes.VaultNotes.index_compartment

        def slow(notes, node, *a, **k):
            if node.project is not None:
                time.sleep(0.02)                     # 40 hidden x 0.02 s = 0.8 s, past the 0.5 s limit
            return real(notes, node, *a, **k)
        self.driver.notes.deadline_seconds = 0.5
        answers = {}
        with mock.patch.object(vault_notes.VaultNotes, "index_compartment", slow):
            for hidden_present in (True, False):
                self.build(hidden_present)
                self.driver.notes.deadline_seconds = 0.5
                answers[hidden_present] = (
                    self.call("backlinks", "outsider", raw=True, ref=note_ref(self.CENTRE), compartment_id=self.cid(self.CENTRE)),
                    self.call("neighbourhood", "outsider", raw=True, ref=note_ref(self.CENTRE), compartment_id=self.cid(self.CENTRE)))
        self.assertEqual(answers[True], answers[False])
        bl, nb = (json.loads(x) for x in answers[True])
        self.assertEqual((self.paths(bl["backlinks"]), bl["retrieval"]["status"]), ([self.V], "complete"))
        self.assertEqual((self.paths(nb["nodes"]), nb["retrieval"]["status"]), ([self.V], "complete"))


class MemoryTests(unittest.TestCase):
    """The design estimates tens of MB for the K1W lists and the inverted name map over about 10,000 notes. Measured
    here on a synthetic graph of 10,000 notes and 20,000 wikilinks (plus 20,000 K1 edges), with tracemalloc: the index
    with K1W against the same graph without it. Printed (stderr) and bounded."""
    NOTES, LINKS = 10000, 20000

    def graph(self, k1w):
        rnd = random.Random(7)
        nodes, edges = [], []
        paths = ["knowledge/shared/area-%02d/note-%05d.md" % (i % 40, i) for i in range(self.NOTES)]
        per = self.LINKS // self.NOTES
        for i, path in enumerate(paths):
            node = {"id": path, "path": path, "title": "Synthetic note %05d" % i, "type": "note",
                    **dict.fromkeys(vault_notes.K1_NODE_KEYS), "aliases": [], "tombstoned": False, "retracted": False}
            bodies = []
            for _ in range(per):
                j = rnd.randrange(self.NOTES)
                bodies.append("note-%05d|Shown text %d" % (j, j) if rnd.random() < 0.3 else "note-%05d" % j)
                edges.append({"from": path, "to": paths[j], "raw": bodies[-1]})
            if k1w:
                node.update({"wikilinks": bodies, "wikilinks_truncated": False})
            nodes.append(node)
        return {"nodes": nodes, "edges": edges}

    def measure(self, k1w):
        # What the index RETAINS once the broker's answer is dropped (as IndexKeeper does): the graph is built under
        # tracing, so the body strings the index keeps are counted, then freed with everything the index does not hold.
        import gc
        gc.collect()
        tracemalloc.start()
        g = self.graph(k1w)
        started = time.perf_counter()
        index = vault_notes.VaultIndex(g, time.time())
        took = time.perf_counter() - started
        del g
        gc.collect()
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.peaks = getattr(self, "peaks", []) + [peak]
        return index, current, took

    def test_memory_of_the_lists_and_the_inverted_map(self):
        k1, k1_bytes, k1_s = self.measure(False)
        full, full_bytes, full_s = self.measure(True)
        self.assertFalse(k1.complete)
        self.assertTrue(full.complete)
        self.assertLessEqual(sum(len(v) for v in full.links_of.values()), self.LINKS)
        started = time.perf_counter()
        named = full.naming("knowledge/shared/area-00/note-00000.md")
        lookup = time.perf_counter() - started
        sys.stderr.write("\nG2 memory, %d notes / %d wikilinks: K1 index %.1f MB (built %.2f s); K1W index %.1f MB "
                         "(built %.2f s); K1W lists + inverted map %.1f MB; peak while building %.1f / %.1f MB (graph answer "
                         "included); one naming lookup %.2f ms (%d sources)\n"
                         % (self.NOTES, self.LINKS, k1_bytes / 1e6, k1_s, full_bytes / 1e6, full_s,
                            (full_bytes - k1_bytes) / 1e6, self.peaks[0] / 1e6, self.peaks[1] / 1e6, lookup * 1e3,
                            len(named)))
        self.assertLess(full_bytes - k1_bytes, 64 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
