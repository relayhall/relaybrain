"""Search ratings (knowledge views S9): the broker's own per-hit fields reach the source wire, additively.

Synthetic broker double and synthetic identities only. `score` keeps its meaning (this service's own RRF);
the new fields are `explain`, `authorityClass` and `superseded`, and a newer version is linked only when the
caller may read it.
"""
import hashlib, json, pathlib, re, secrets, tempfile, time, unittest
from types import SimpleNamespace
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient
from relaybrain.control import Control
from relaybrain.security import Guardian
from relaybrain.service import Service, validate, ratings
from relaybrain.http import application
from relaybrain.bm25 import TOKENIZER_VERSION, fold, tokenize, word_match_share
from relaybrain.query_rules import ARCHIVE_DATE_HINT, CODE_SOURCE_HINT, analyze_query, read_query
from relaybrain.drivers.fabric import (KnowledgeFabricDriver, CATEGORIES, Ranking, note_ref, ref_path, score_max,
                                       authority_class)
from test_kf_driver import (FakeBroker, ACCOUNT_A, ACCOUNT_B, ACCOUNT_C, PROJECT, MAP, SHARED, WRAP, SOURCE, PRIV_A,
                            PRIV_B, PROJ_META, PROJ_PLAIN)

SCHEMA = pathlib.Path(__file__).resolve().parents[1] / "src" / "relaybrain" / "contracts" / "selector-v2.schema.json"
# The selector-v2 contract after amendment v1.5 (search ratings S1/S2) and the CodeMap v2 request flags (slice CM-2a:
# sourceSearchRequest include_codemap / codemap_only, query.sources admitting "codemap"). The core pins the same bytes
# (backend/src/__tests__/knowledgeSelectorSchemaPin.test.ts, docs/contracts/knowledge-v2/selector-amendment-v1.4.md;
# the core re-pins in its CodeMap slice RM-1b): one contract, two readers, one value. A constant, never computed from
# the file. The bytes before CM-2a: 0b2aff22c784bdc8e35c9c0fc8a33fc933106dfe4063b2093649a3b39ea2d704.
# MOVED with S0b (card 029705b4, design v0.2 section 3 G2/C1): $defs.compartment gains kind/project. The source's
# copy moves first (as in CM-2a); the core moves its copy, its pin and the amendment (v1.8) beside it in S0a.
# Round 2 (V-169 B1) made `project` required with kind project; round 1's a441293d... never shipped.
# v1.7 was ce96989a324cbd5f2fd89ede55191a89d0f586cb9e13c54bfcf7f69984b27ecd.
SELECTOR_V2_SCHEMA_SHA256 = "6fc2835f4e96ff8832cb59c40dd1546a43e78cadf2a6aa9a6266d4c76e22b563"
NEWER = "knowledge/sources/clawboard/00000000-0000-4000-8000-0000000000aa/2026-10-10--bcdef123.md"
MISSING = "knowledge/sources/clawboard/00000000-0000-4000-8000-0000000000aa/2026-10-11--cdef1234.md"
ONE = 1.0 / 61


class RatedBroker(FakeBroker):
    """The broker's search answer as the broker shapes it: per-hit score/retrievers/superseded_by, plus mode."""

    def __init__(self):
        super().__init__()
        self.rows, self.envelope, self.bodies = None, {"mode": "hybrid", "coverage": "full"}, []

    def __call__(self, method, target, body, timeout):
        if target == "/v0/search" and self.rows is not None:
            self.calls.append(("search", body["query"]))
            self.bodies.append(dict(body))
            return 200, {"results": [dict(row) for row in self.rows][:body["limit"]], **self.envelope}
        return super().__call__(method, target, body, timeout)


def hit(path, score, retrievers=("lexical", "semantic"), **extra):
    return {"path": path, "score": score, "scope": "x", "retrievers": list(retrievers), **extra}


class SearchRatingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.c = Control(self.root / "control.db")
        self.key, self.secret = Ed25519PrivateKey.generate(), secrets.token_urlsafe(32)
        self.personal = {}
        for sub, account, label in (("sub-A", ACCOUNT_A, "Alpha"), ("sub-B", ACCOUNT_B, "Beta"), ("sub-C", ACCOUNT_C, "Gamma")):
            self.c.bind(sub, account, "fixture")
            self.personal[sub] = self.c.ensure("synthetic", "personal", account, label, "fixture", owner=account)["id"]
        self.project = self.c.ensure("synthetic", "project", PROJECT, "Project P", "fixture",
                                     grants=[("user", ACCOUNT_C, "read", "project")])["id"]
        self.broker = RatedBroker()
        for path, text in ((SHARED, "# Guardian rules\nneedle canonical\n"), (WRAP, "needle wrap-up\n"),
                           (SOURCE, "needle older snapshot\n"), (NEWER, "needle newer snapshot\n"),
                           (PRIV_A, "# Alpha diary\nneedle alpha\n"), (PRIV_B, "# Beta plans\nneedle beta\n"),
                           (PROJ_META, "---\nrelayhall_project: " + PROJECT + "\n---\nneedle project scoped\n"),
                           (PROJ_PLAIN, "needle project general\n")):
            self.broker.add(path, text)
        self.driver = KnowledgeFabricDriver.from_config(
            self.c, "synthetic", {"broker_url": "http://broker.invalid:8940", "credential_file": "/nonexistent/kf",
                                  "identity_map": MAP}, transport=self.broker)
        self.g = Guardian(self.c, {"test": self.key.public_key()}, "synthetic-core", "synthetic-source", self.secret)
        self.s = Service(self.g, self.root / "cas", [self.driver], ["relaybrain:note", *CATEGORIES])
        self.client = TestClient(application(self.s))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.driver.close()
        self.tmp.cleanup()

    def assertion(self, sub):
        now = int(time.time())
        claims = {"iss": "synthetic-core", "aud": "synthetic-source", "act": "relayhall-core", "sub": sub, "grp": [],
                  "iat": now, "nbf": now - 10, "exp": now + 30, "jti": secrets.token_hex(12)}
        return jwt.encode(claims, self.key, algorithm="EdDSA", headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"})

    # sub-C reads project P, the only active project: a FULL READER, who gets the broker's score (amendment v6 item k).
    # sub-A does not: its hits are "not scored" (NonFullReaderTests below).
    def search(self, rows, sub="sub-C", envelope=None, **changes):
        self.broker.rows = rows
        if envelope is not None:
            self.broker.envelope = envelope
        body = {"protocol_version": 2, "q": "needle-1" + secrets.token_hex(4), "limit": 25, "budget_ms": 8000,
                "assertion": self.assertion(sub), "filter": {"version": 2, "kinds": ["docs"]}, **changes}
        response = self.client.post("/knowledge/search", json=body, headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(response.status_code, 200, response.text)
        answer = response.json()
        validate("sourceSearchResponse", answer)
        return answer, {ref_path(row["ref"]): row for row in answer["results"]}

    def bar(self, row):
        explain = row["explain"]
        return explain["sourceScore"] / explain["sourceScoreMax"]

    # ---- the contract: additive fields, `score` unchanged ------------------------------------------
    def test_contract_score_keeps_its_meaning_and_the_new_fields_are_additive(self):
        answer, rows = self.search([hit(SHARED, round(2 * 1.2 / 61, 6)), hit(PROJ_PLAIN, round(1 / 62 + 1 / 63, 6))])
        # `score` is this service's own RRF over its rankings (one ranking: 1/61, 1/62), never the broker's.
        self.assertEqual(rows[SHARED]["score"], ONE)
        self.assertEqual(rows[PROJ_PLAIN]["score"], 1.0 / 62)
        self.assertEqual(rows[SHARED]["explain"]["sourceScore"], round(2 * 1.2 / 61, 6))
        for row in answer["results"]:
            self.assertTrue(set(row) - {"ref", "title", "snippet", "contentKind", "category", "compartment", "score"}
                            <= {"explain", "authorityClass", "superseded", "match"}, row)
            self.assertNotEqual(row["score"], row["explain"]["sourceScore"])
        schema = json.loads(SCHEMA.read_text())["$defs"]
        self.assertEqual(sorted(schema["result"]["required"]),
                         ["category", "compartment", "contentKind", "ref", "score", "snippet", "title"])
        self.assertEqual(schema["result"]["properties"]["score"], {"type": "number"})
        self.assertEqual(schema["sourceSearchRequest"]["properties"]["include_superseded"], {"type": "boolean"})

    def test_the_schema_is_the_bytes_the_core_pins(self):
        self.assertEqual(hashlib.sha256(SCHEMA.read_bytes()).hexdigest(), SELECTOR_V2_SCHEMA_SHA256)

    def test_the_schema_bounds_the_new_fields(self):
        base = {"ref": note_ref(SHARED), "title": "", "snippet": "", "contentKind": "docs", "category": "kf:shared",
                "compartment": {"id": PROJECT}, "score": 0.5}
        validate("result", {**base, "explain": {"retrievers": ["lexical"], "legs": {"lexical": 1},
                                                "sourceScore": 0.01, "sourceScoreMax": 0.02, "scoreKind": "rank-agreement"},
                            "authorityClass": "canonical", "superseded": {"by": {"ref": note_ref(WRAP), "compartment": {"id": PROJECT}}}})
        for bad in ({"explain": {"retrievers": ["vector"]}}, {"explain": {"retrievers": [], "extra": 1}},
                    {"explain": {"retrievers": [], "sourceScore": 0.1}}, {"explain": {"retrievers": [], "legs": {"x": 1}}},
                    {"authorityClass": "gospel"}, {"superseded": {"by": {"ref": note_ref(WRAP)}}},
                    {"superseded": {"newer": True}}):
            with self.assertRaises(Exception, msg=repr(bad)):
                validate("result", {**base, **bad})

    # ---- the bar: the broker's own score against the best possible in the mode that ran ------------
    def test_a_canonical_hit_found_first_by_both_legs_fills_the_bar(self):
        _answer, rows = self.search([hit(SHARED, round(2 * 1.2 / 61, 6))])
        explain = rows[SHARED]["explain"]
        self.assertEqual(explain["retrievers"], ["lexical", "semantic"])
        self.assertEqual(explain["scoreKind"], "kf-weighted-rrf")
        self.assertEqual(explain["sourceScoreMax"], score_max(2))
        self.assertAlmostEqual(self.bar(rows[SHARED]), 1.0, places=4)
        self.assertEqual(rows[SHARED]["authorityClass"], "canonical")

    def test_one_leg_at_rank_one_fills_half_the_bar(self):
        # A canonical hit found first by the lexical leg alone, in a hybrid answer: (1.2/61) / (2 x 1.2/61).
        _answer, rows = self.search([hit(SHARED, round(1.2 / 61, 6), ("lexical",))])
        self.assertEqual(rows[SHARED]["explain"]["retrievers"], ["lexical"])
        self.assertAlmostEqual(self.bar(rows[SHARED]), 0.5, places=4)
        # The same rank for a note with no authority weight fills "about half": (1/61) / (2.4/61).
        _answer, rows = self.search([hit(PROJ_PLAIN, round(1 / 61, 6), ("semantic",))])
        self.assertAlmostEqual(self.bar(rows[PROJ_PLAIN]), 1 / 2.4, places=4)
        self.assertNotIn("authorityClass", rows[PROJ_PLAIN])

    def test_wrap_ups_are_classed_and_damped_by_the_broker_not_here(self):
        _answer, rows = self.search([hit(WRAP, round(0.85 * 2 / 61, 6))])
        self.assertEqual(rows[WRAP]["authorityClass"], "wrap-up")
        self.assertAlmostEqual(self.bar(rows[WRAP]), 0.85 / 1.2, places=4)
        self.assertEqual(authority_class("knowledge/shared/canonicalx/a.md"), None)

    def test_no_bar_when_the_broker_score_is_not_of_the_rrf_family(self):
        # A scan's own score can fall inside the RRF range by chance; it is still not an RRF score.
        rows_in = [hit(SHARED, round(1.2 / 61, 6), ("lexical",)), hit(PROJ_PLAIN, None, ("lexical",)),
                   hit(WRAP, 7.5, ("lexical",))]
        for envelope in ({"mode": "lexical"}, {"mode": "hybrid", "fallback": "lexical-scan"}, {}):
            _answer, rows = self.search(rows_in, envelope=envelope)
            for rank, path in enumerate((SHARED, PROJ_PLAIN, WRAP), 1):
                self.assertEqual(rows[path]["explain"], {"retrievers": ["lexical"], "legs": {"lexical": rank}}, envelope)
        # The index engine's lexical mode is one RRF leg; a partial hybrid answer counts the legs its hits name.
        _answer, rows = self.search([hit(SHARED, round(1.2 / 61, 6), ("lexical",))], envelope={"mode": "lexical", "engine": "qdrant"})
        self.assertEqual(rows[SHARED]["explain"]["sourceScoreMax"], score_max(1))
        self.assertAlmostEqual(self.bar(rows[SHARED]), 1.0, places=4)
        _answer, rows = self.search([hit(SHARED, round(1.2 / 61, 6), ("lexical",))],
                                    envelope={"mode": "hybrid", "partial": [{"leg": "dense", "reason": "timeout"}]})
        self.assertEqual(rows[SHARED]["explain"]["sourceScoreMax"], score_max(1))
        # A score above the best possible is not trusted as one: the hit is "not scored".
        _answer, rows = self.search([hit(SHARED, 0.5)])
        self.assertEqual(rows[SHARED]["explain"], {"retrievers": ["lexical", "semantic"], "legs": {"lexical": 1, "semantic": 1}})

    def test_broker_fields_are_bounded_on_the_way_in(self):
        _answer, rows = self.search([hit(SHARED, True, ["lexical", "rumour", "lexical"], superseded_by="../../etc/passwd")])
        self.assertEqual(rows[SHARED]["explain"], {"retrievers": ["lexical"], "legs": {"lexical": 1}})
        self.assertNotIn("superseded", rows[SHARED])

    # ---- a single ranking, and the native legs ("rank agreement") -----------------------------------
    def test_a_single_ranking_source_shows_no_bar(self):
        self.assertEqual(ratings("r1", ONE, [["r1", "r2"]], [None]), {})
        self.assertEqual(ratings("r1", ONE, [["r1"]], ["lexical"]), {"explain": {"retrievers": ["lexical"], "legs": {"lexical": 1}}})

    def test_fused_legs_are_rank_agreement(self):
        both = ratings("r1", 2 * ONE, [["r1", "r2"], ["r1"]], ["lexical", "semantic"])
        self.assertEqual(both, {"explain": {"retrievers": ["lexical", "semantic"], "legs": {"lexical": 1, "semantic": 1},
                                            "sourceScore": 2 * ONE, "sourceScoreMax": 2 / 61, "scoreKind": "rank-agreement"}})
        one = ratings("r2", 1.0 / 62, [["r1", "r2"], ["r1"]], ["lexical", "semantic"])
        self.assertEqual(one["explain"]["legs"], {"lexical": 2})
        self.assertAlmostEqual(one["explain"]["sourceScore"] / one["explain"]["sourceScoreMax"], 61 / 124)

    def test_service_fuses_legs_of_unrated_stores(self):
        refs = [note_ref(SHARED), note_ref(PROJ_PLAIN)]
        lexical = SimpleNamespace(compartments=None, leg="lexical", query=lambda *args: list(refs),
                                  ref_prefix="kf:", hydrate=self.driver.hydrate, deadline_seconds=2.5)
        semantic = SimpleNamespace(compartments=None, leg="semantic", query=lambda *args: [refs[0]])
        self.s.drivers = [lexical, semantic]
        _answer, rows = self.search(None)
        self.assertEqual(rows[SHARED]["explain"]["scoreKind"], "rank-agreement")
        self.assertAlmostEqual(self.bar(rows[SHARED]), 1.0)
        self.assertEqual(rows[PROJ_PLAIN]["explain"]["legs"], {"lexical": 2})
        self.assertNotIn("authorityClass", rows[SHARED])  # a store that says nothing about authority gets none
        self.s.drivers = [SimpleNamespace(**{k: v for k, v in vars(lexical).items() if k != "leg"})]
        _answer, rows = self.search(None)
        self.assertNotIn("explain", rows[SHARED])  # one unlabelled ranking: rank only, no bar

    # ---- superseded: the word always; the newer version only when this caller may read it ---------
    def test_superseded_links_a_newer_version_the_caller_can_read(self):
        before = len(self.audit_rows())
        _answer, rows = self.search([hit(SOURCE, round(1 / 61, 6), superseded_by=NEWER)])
        by = rows[SOURCE]["superseded"]["by"]
        self.assertEqual(by, {"ref": note_ref(NEWER), "compartment": {"id": self.driver.base_ids["sources"],
                                                                        "label": "Knowledge Fabric: sources", "kind": "base"}})
        released = [json.loads(r)["refs"] for r in self.audit_rows()[before:] if json.loads(r).get("decision") == "allow"]
        self.assertIn([note_ref(NEWER)], released)  # the link's release is audited like a hit

    def test_superseded_to_an_unreadable_newer_version_is_the_word_only(self):
        # Another account's private note (refused before any broker read), a project note this caller is not
        # granted (refused after the read), and a path that does not exist answer exactly alike: no existence leak.
        answers = {}
        for newer in (PRIV_B, PROJ_META, MISSING):
            self.broker.calls.clear()
            _answer, rows = self.search([hit(SOURCE, round(1 / 61, 6), superseded_by=newer)], sub="sub-A")
            answers[newer] = rows[SOURCE]["superseded"]
            self.assertEqual(rows[SOURCE]["superseded"], {}, newer)
            self.assertNotIn(("note", PRIV_B), self.broker.calls)
        self.assertEqual(len({json.dumps(v) for v in answers.values()}), 1)
        # The project's own reader is linked to the same newer version.
        _answer, rows = self.search([hit(SOURCE, round(1 / 61, 6), superseded_by=PROJ_META)], sub="sub-C")
        self.assertEqual(rows[SOURCE]["superseded"]["by"]["ref"], note_ref(PROJ_META))

    def test_a_hit_that_is_not_superseded_carries_no_marker(self):
        _answer, rows = self.search([hit(SHARED, round(1 / 61, 6))])
        self.assertNotIn("superseded", rows[SHARED])

    # ---- older versions only on request ------------------------------------------------------------
    def test_older_versions_are_asked_for_only_on_request(self):
        self.search([hit(SHARED, round(1 / 61, 6))])
        self.assertNotIn("include_superseded", self.broker.bodies[-1])
        self.search([hit(SHARED, round(1 / 61, 6))], include_superseded=True)
        self.assertIs(self.broker.bodies[-1]["include_superseded"], True)
        response = self.client.post("/knowledge/search", headers={"Authorization": "Bearer " + self.secret}, json={
            "protocol_version": 2, "q": "needle", "limit": 5, "assertion": self.assertion("sub-A"),
            "filter": {"version": 2, "kinds": ["docs"]}, "include_superseded": "yes"})
        self.assertNotEqual(response.status_code, 200)

    def test_the_two_views_are_cached_apart(self):
        rows = [hit(SHARED, round(1 / 61, 6))]
        self.broker.rows = rows
        scope = frozenset({self.driver.base_ids["shared"]})
        stop = time.monotonic() + 5
        self.driver._search("same", scope, stop)
        self.driver._search("same", scope, stop, include_superseded=True)
        self.assertEqual(len(self.broker.bodies), 2)

    def test_a_driver_ranking_is_a_plain_list(self):
        ranking = Ranking(["a"], {"a": {"explain": {"retrievers": []}}})
        self.assertEqual(ranking, ["a"])
        self.assertIsInstance(ranking, list)

    def audit_rows(self):
        with self.c.connect() as c:
            return [row[0] for row in c.execute("SELECT body FROM events ORDER BY rowid")]

    # ---- amendment v6 item (k): the score only for a full reader ---------------------------------------------------
    def test_a_non_full_reader_is_not_scored_and_learns_nothing_of_hidden_hits(self):
        # sub-A cannot read PROJ_META (project P). The broker ranks it anyway; its presence above sub-A's hits lowers
        # their broker score, and a hidden hit found by a second retriever doubles the maximum. sub-A's WHOLE answer
        # is the same with and without it: no score, no maximum; rank, retrievers and authority class unchanged.
        visible = [hit(SHARED, round(1.2 / 62, 6), ("lexical",)), hit(PROJ_PLAIN, round(1 / 63, 6), ("lexical",))]
        hidden_above = [hit(PROJ_META, round(1 / 61, 6), ("lexical",))]
        hidden_second_leg = [hit(PROJ_META, round(1 / 61, 6), ("semantic",))]
        partial = {"mode": "hybrid", "partial": [{"leg": "dense", "reason": "timeout"}]}
        cases = {"hybrid": ({"mode": "hybrid", "coverage": "full"}, hidden_above),
                 "partial": (partial, hidden_second_leg)}
        for name, (envelope, hidden) in cases.items():
            with self.subTest(case=name):
                without, rows = self.search(visible, sub="sub-A", envelope=envelope)
                with_hidden, _rows = self.search(hidden + visible, sub="sub-A", envelope=envelope)
                # the whole answer, byte for byte, but for the per-answer random fence sentinels (security.fence)
                same = lambda answer: re.sub(r"UNTRUSTED_rb_[0-9a-f]{24}", "UNTRUSTED_rb_X", json.dumps(answer, sort_keys=True))
                self.assertEqual(same(without), same(with_hidden))
                self.assertEqual([ref_path(r["ref"]) for r in without["results"]], [SHARED, PROJ_PLAIN])
                self.assertEqual(rows[SHARED]["explain"], {"retrievers": ["lexical"], "legs": {"lexical": 1}})
                self.assertEqual(rows[PROJ_PLAIN]["explain"], {"retrievers": ["lexical"], "legs": {"lexical": 2}})
                self.assertEqual(rows[SHARED]["authorityClass"], "canonical")
                for row in without["results"]:
                    self.assertFalse({"sourceScore", "sourceScoreMax", "scoreKind"} & set(row["explain"]), row)
                # the full reader still gets the score (and may read the note ranked above)
                _full, full_rows = self.search(hidden + visible, sub="sub-C", envelope=envelope)
                self.assertIn("sourceScore", full_rows[SHARED]["explain"])
                self.assertEqual(full_rows[SHARED]["explain"]["scoreKind"], "kf-weighted-rrf")

    def test_full_reader_needs_every_active_project(self):
        # A second active project sub-C cannot read makes sub-C a non-full reader: no score.
        self.c.ensure("synthetic", "project", "33333333-4444-4555-8666-777777777777", "Project Q", "fixture",
                      grants=[("user", ACCOUNT_A, "read", "project")])
        _answer, rows = self.search([hit(SHARED, round(2 * 1.2 / 61, 6))], sub="sub-C")
        self.assertEqual(rows[SHARED]["explain"], {"retrievers": ["lexical", "semantic"], "legs": {"lexical": 1, "semantic": 1}})

    def test_an_inactive_project_is_not_part_of_the_full_reader_test(self):
        q = self.c.ensure("synthetic", "project", "44444444-5555-4666-8777-888888888888", "Project R", "fixture",
                          grants=[("user", ACCOUNT_A, "read", "project")])["id"]
        _answer, rows = self.search([hit(SHARED, round(2 * 1.2 / 61, 6))], sub="sub-C")
        self.assertNotIn("sourceScore", rows[SHARED]["explain"])
        self.c.deactivate(q, "fixture")
        _answer, rows = self.search([hit(SHARED, round(2 * 1.2 / 61, 6))], sub="sub-C")
        self.assertIn("sourceScore", rows[SHARED]["explain"])

    # ---- S1: KF BM25 tokenizer parity, match field, released-only leg ranks, prefix narrowing ----
    def test_kf_bm25_tokenizer_version_pin_and_parity(self):
        self.assertEqual(TOKENIZER_VERSION, "kf-bm25-v1")
        self.assertEqual(fold("Żółw Łódź przywrócić".lower()), "zolw lodz przywrocic")
        self.assertEqual(tokenize("the and or jest oraz w"), [])
        self.assertEqual(tokenize("Żółw w łodzi"), ["żółw", "zolw", "łodzi", "lodzi"])
        self.assertIn("1.0.0-beta.28", tokenize("release 1.0.0-beta.28"))
        self.assertIn("rrf_fuse", tokenize("def rrf_fuse()"))
        self.assertEqual(word_match_share("guardian canonical missing", "Guardian rules", "needle canonical"), 0.67)
        self.assertEqual(word_match_share("the and or", "Guardian rules", "needle canonical"), 0.0)

    def test_schema_bounds_match_and_reading_fields(self):
        base = {"ref": note_ref(SHARED), "title": "", "snippet": "", "contentKind": "docs", "category": "kf:shared",
                "compartment": {"id": PROJECT}, "score": 0.5}
        validate("result", {**base, "match": {"meaning": 0.71, "words": 0.75, "strength": "strong",
                                              "wordScoreRaw": 8.42, "rules": ["R1", "R7"]}})
        for bad_match in (
            {"meaning": 0.5},  # words is required
            {"words": 1.1},
            {"words": -0.1},
            {"words": 0.5, "meaning": 1.01},
            {"words": 0.5, "meaning": -0.01},
            {"words": 0.5, "strength": "medium"},
            {"words": 0.5, "extra": 1},
            {"words": 0.5, "rules": [""]},
        ):
            with self.assertRaises(Exception, msg=repr(bad_match)):
                validate("result", {**base, "match": bad_match})

        base_resp = {"protocol_version": 2, "results": [], "retrieval": {"status": "complete", "reasons": []}}
        validate("sourceSearchResponse", {
            **base_resp,
            "reading": {"kinds": ["code identifier"], "rules": ["R3"], "hint": CODE_SOURCE_HINT, "reranker": "skipped"},
        })
        for bad_reading in (
            {"kinds": ["concept"]},  # rules required
            {"rules": ["R12"]},      # kinds required
            {"kinds": ["concept"], "rules": ["R12"], "extra": True},
            {"kinds": ["concept"], "rules": ["R12"], "hint": ""},
        ):
            with self.assertRaises(Exception, msg=repr(bad_reading)):
                validate("sourceSearchResponse", {**base_resp, "reading": bad_reading})

    def test_match_field_s1_meaning_words_strength_and_full_reader_raw_bm25(self):
        # Broker hit with legScores (dense clamped/rounded, bm25 raw) and a hit without legScores (backward compat).
        rows_in = [
            hit(SHARED, round(2 * 1.2 / 61, 6), ("lexical", "semantic"), legScores={"dense": 0.714, "bm25": 9.875}),
            hit(PROJ_PLAIN, round(1 / 62, 6), ("lexical",)),
        ]
        # Default: rating_thresholds is None -> strength is omitted; sub-C (full reader) receives wordScoreRaw.
        _answer, rows = self.search(rows_in, sub="sub-C", q="guardian canonical missing fourth")
        self.assertEqual(rows[SHARED]["match"], {"meaning": 0.71, "words": 0.5, "wordScoreRaw": 9.875})
        self.assertEqual(rows[PROJ_PLAIN]["match"], {"words": 0.0})
        self.assertNotIn("strength", rows[SHARED]["match"])

        # Non-full reader (sub-A) NEVER receives wordScoreRaw (S-N1), even when broker sends legScores.bm25.
        _answer_a, rows_a = self.search(rows_in, sub="sub-A", q="guardian canonical missing fourth")
        self.assertEqual(rows_a[SHARED]["match"], {"meaning": 0.71, "words": 0.5})
        self.assertNotIn("wordScoreRaw", rows_a[SHARED]["match"])
        self.assertNotIn("wordScoreRaw", self.driver._explain(SHARED, (0.01, ("lexical",), None, {"bm25": 9.875}), 2, False))
        self.assertEqual(self.driver._explain(SHARED, (0.01, ("lexical",), None, {"bm25": 9.875}), 2, True)["wordScoreRaw"], 9.875)

        # Meaning clamping to [0, 1] and invalid legScores handling.
        _answer_c, rows_c = self.search([
            hit(SHARED, round(2 * 1.2 / 61, 6), ("lexical", "semantic"), legScores={"dense": 1.35, "bm25": True}),
            hit(PROJ_PLAIN, round(1 / 62, 6), ("lexical", "semantic"), legScores={"dense": -0.25}),
        ], sub="sub-C", q="needle")
        self.assertEqual(rows_c[SHARED]["match"], {"meaning": 1.0, "words": 1.0})
        self.assertEqual(rows_c[PROJ_PLAIN]["match"], {"meaning": 0.0, "words": 1.0})

        # Once rating_thresholds (Tm, Tw) are configured, strength is computed ("weak" iff meaning < Tm and words < Tw).
        self.driver.rating_thresholds = {"meaning": 0.65, "words": 0.5}
        try:
            _ans_t, rows_t = self.search([
                hit(SHARED, round(2 * 1.2 / 61, 6), ("lexical", "semantic"), legScores={"dense": 0.71, "bm25": 4.2}),
                hit(PROJ_PLAIN, round(1 / 62, 6), ("lexical", "semantic"), legScores={"dense": 0.40, "bm25": 1.1}),
                hit(WRAP, round(0.85 / 63, 6), ("lexical",)),
            ], sub="sub-A", q="guardian canonical unrelated terms")
            # SHARED has meaning 0.71 >= 0.65 and words 0.5 >= 0.5 -> strong
            self.assertEqual(rows_t[SHARED]["match"]["strength"], "strong")
            # PROJ_PLAIN has meaning 0.40 < 0.65 and words 0.0 < 0.5 -> weak
            self.assertEqual(rows_t[PROJ_PLAIN]["match"]["strength"], "weak")
            # WRAP has no meaning and words 0.0 < 0.5 -> weak
            self.assertEqual(rows_t[WRAP]["match"]["strength"], "weak")
        finally:
            self.driver.rating_thresholds = None

        # Off-switch: match=False omits match from results.
        self.driver.match = False
        try:
            _ans_off, rows_off = self.search(rows_in, sub="sub-C", q="guardian canonical")
            self.assertNotIn("match", rows_off[SHARED])
        finally:
            self.driver.match = True

    def test_explain_legs_recomputed_over_released_hits_only(self):
        # Hidden hits (PRIV_B, PROJ_META) have higher legScores than visible hits (SHARED, PROJ_PLAIN),
        # and visible hits disagree between lexical (SHARED > PROJ_PLAIN) and semantic (PROJ_PLAIN > SHARED).
        rows_in = [
            hit(PRIV_B, round(2 / 61, 6), ("lexical", "semantic"), legScores={"bm25": 50.0, "dense": 0.99}),
            hit(PROJ_META, round(2 / 62, 6), ("lexical", "semantic"), legScores={"bm25": 40.0, "dense": 0.95}),
            hit(SHARED, round(2 * 1.2 / 63, 6), ("lexical", "semantic"), legScores={"bm25": 10.0, "dense": 0.60}),
            hit(PROJ_PLAIN, round(2 / 64, 6), ("lexical", "semantic"), legScores={"bm25": 5.0, "dense": 0.85}),
        ]
        _answer, rows = self.search(rows_in, sub="sub-A", q="needle")
        # Released hits are SHARED and PROJ_PLAIN only; leg ranks must be 1 and 2, never 3 and 4!
        self.assertEqual(rows[SHARED]["explain"]["legs"], {"lexical": 1, "semantic": 2})
        self.assertEqual(rows[PROJ_PLAIN]["explain"]["legs"], {"lexical": 2, "semantic": 1})

    def test_prefix_narrowing_and_broker_dropped_scopes_excluded_concealment(self):
        # S-N4: sub-A's broker request narrows prefixes to allowed base areas + sub-A's own personal prefix only.
        self.broker.envelope = {
            "mode": "hybrid",
            "coverage": "full",
            "dropped": 7,
            "scopes_excluded": ["private", "projects"],
        }
        with_leak_env, _ = self.search([hit(SHARED, round(1.2 / 61, 6), ("lexical",))], sub="sub-A", q="needle-1a2b3c4d")
        sent_prefixes = self.broker.bodies[-1].get("prefixes")
        self.assertEqual(
            sent_prefixes,
            ["knowledge/shared/", "knowledge/public/", "knowledge/projects/", "knowledge/sources/", "knowledge/users/alpha-1/"],
        )
        # S-N5(a): broker `dropped` and `scopes_excluded` are NEVER forwarded by RelayBrain.
        self.assertNotIn("dropped", with_leak_env)
        self.assertNotIn("scopes_excluded", with_leak_env)
        self.assertNotIn("dropped", with_leak_env["retrieval"])
        self.assertNotIn("scopes_excluded", with_leak_env["retrieval"])

        self.broker.envelope = {"mode": "hybrid", "coverage": "full"}
        clean_env, _ = self.search([hit(SHARED, round(1.2 / 61, 6), ("lexical",))], sub="sub-A", q="needle-1a2b3c4d")
        same = lambda answer: re.sub(r"UNTRUSTED_rb_[0-9a-f]{24}", "UNTRUSTED_rb_X", json.dumps(answer, sort_keys=True))
        self.assertEqual(same(with_leak_env), same(clean_env))

        # Deactivating a base compartment excludes its prefix from the broker request.
        self.c.deactivate(self.driver.base_ids["sources"], "fixture")
        self.search([hit(SHARED, round(1.2 / 61, 6), ("lexical",))], sub="sub-A", q="needle-2a2b3c4d")
        self.assertEqual(
            self.broker.bodies[-1].get("prefixes"),
            ["knowledge/shared/", "knowledge/public/", "knowledge/projects/", "knowledge/users/alpha-1/"],
        )

    def test_strict_concealment_across_match_reading_and_legs_with_hidden_code_hit(self):
        # Hidden note PROJ_META contains code token `rrf_fuse` while visible note SHARED does not.
        # Non-member sub-A must receive byte-identical response (including reading.hint, match, explain.legs)
        # whether PROJ_META is returned by the broker or not!
        self.broker.add(PROJ_META, "---\nrelayhall_project: " + PROJECT + "\n---\nneedle rrf_fuse implementation\n")
        visible = [
            hit(SHARED, round(1.2 / 62, 6), ("lexical", "semantic"), legScores={"bm25": 4.0, "dense": 0.62}),
            hit(PROJ_PLAIN, round(1 / 63, 6), ("lexical",), legScores={"bm25": 2.0}),
        ]
        hidden = [
            hit(PRIV_B, round(2 / 61, 6), ("lexical", "semantic"), legScores={"bm25": 20.0, "dense": 0.95}),
            hit(PROJ_META, round(2 / 61, 6), ("lexical", "semantic"), legScores={"bm25": 18.0, "dense": 0.91}),
        ]
        without, _ = self.search(visible, sub="sub-A", q="rrf_fuse needle")
        with_hidden, _ = self.search(hidden + visible, sub="sub-A", q="rrf_fuse needle")
        same = lambda answer: re.sub(r"UNTRUSTED_rb_[0-9a-f]{24}", "UNTRUSTED_rb_X", json.dumps(answer, sort_keys=True))
        self.assertEqual(same(without), same(with_hidden))
        self.assertEqual(without["reading"], {
            "kinds": ["code identifier"],
            "rules": ["R3"],
            "hint": CODE_SOURCE_HINT,
        })
        # Full reader sub-C CAN read PROJ_META, so for sub-C the code token IS found in an admitted note and no hint is emitted.
        full_ans, _ = self.search(hidden + visible, sub="sub-C", q="rrf_fuse needle")
        self.assertEqual(full_ans["reading"], {"kinds": ["code identifier"], "rules": ["R3"]})

    # ---- S2: deterministic query rules R1-R12 (EN + PL) and query_rules modes ---------------------
    def test_s2_query_rules_r1_to_r12_en_and_pl(self):
        today = __import__("datetime").date(2026, 11, 15)
        notes = [
            (SHARED, "Guardian rules", "needle canonical"),
            (PROJ_PLAIN, "Dispatcher handover", "needle project general"),
        ]
        # R1: E-number
        self.assertEqual(
            read_query("E127 BM25 keyword index", notes, today=today),
            {"kinds": ["e-number"], "rules": ["R1"]},
        )
        self.assertEqual(
            read_query("ruling E22a", notes, today=today),
            {"kinds": ["e-number", "note-type"], "rules": ["R1", "R6"]},
        )
        # R2: Card id, sha, uuid
        self.assertEqual(
            read_query("44f6f690-3360-4253-9ff6-cc08c757137c", notes, today=today),
            {"kinds": ["card-or-sha"], "rules": ["R2"]},
        )
        self.assertEqual(
            read_query("commit d1270baa8aa3", notes, today=today),
            {"kinds": ["card-or-sha"], "rules": ["R2"]},
        )
        # R3: Code identifier (with and without admitted note containing the token)
        self.assertEqual(
            read_query("KF_HYBRID_ENGINE", notes, today=today),
            {"kinds": ["code identifier"], "rules": ["R3"], "hint": CODE_SOURCE_HINT},
        )
        self.assertEqual(
            read_query("guardian_rules", [(SHARED, "Guardian rules", "def guardian_rules(): pass")], today=today),
            {"kinds": ["code identifier"], "rules": ["R3"]},
        )
        # R4: Date (EN + PL + relative)
        r4_old = read_query("released on 28 October 2026", notes, today=today)
        self.assertIn("R4", r4_old["rules"])
        self.assertIn("R6", r4_old["rules"])
        self.assertEqual(r4_old.get("hint"), ARCHIVE_DATE_HINT)

        r4_pl = read_query("wydanie 28 października 2026", notes, today=today)
        self.assertEqual(r4_pl["rules"], ["R4", "R6", "R9"])
        self.assertEqual(r4_pl["kinds"], ["date", "note-type", "polish"])
        self.assertEqual(r4_pl.get("hint"), ARCHIVE_DATE_HINT)

        r4_recent_rich = read_query(
            "2026-11-14",
            [
                ("a.md", "Note 1", "2026-11-14 entry"),
                ("b.md", "Note 2", "2026-11-14 entry"),
                ("c.md", "Note 3", "2026-11-14 entry"),
            ],
            today=today,
        )
        self.assertEqual(r4_recent_rich, {"kinds": ["date"], "rules": ["R4"]})

        # R5 + R6: Latest + Type word (EN & PL)
        self.assertEqual(
            read_query("latest dispatcher handover", notes, today=today),
            {"kinds": ["latest", "note-type"], "rules": ["R5", "R6"]},
        )
        self.assertEqual(
            read_query("najnowszy raport", notes, today=today),
            {"kinds": ["latest", "note-type", "polish"], "rules": ["R5", "R6", "R9"]},
        )
        # R7: Exact title (quoted or folded title match)
        self.assertEqual(
            read_query('"Knowledge fabric architecture"', notes, today=today),
            {"kinds": ["exact-title", "project"], "rules": ["R7", "R10"]},
        )
        self.assertEqual(
            read_query("  guardian   rules ", notes, today=today),
            {"kinds": ["exact-title"], "rules": ["R7"]},
        )
        # R8 + R9: How-to (EN & PL)
        self.assertEqual(
            read_query("how to install skill", notes, today=today),
            {"kinds": ["how-to"], "rules": ["R8"]},
        )
        self.assertEqual(
            read_query("jak przywrócić kopię bazy danych", notes, today=today),
            {"kinds": ["how-to", "polish"], "rules": ["R8", "R9"]},
        )
        # R10 & R11: Project words vs Mine cancelling R10
        self.assertEqual(
            read_query("RelayBrain architecture", notes, today=today),
            {"kinds": ["project"], "rules": ["R10"]},
        )
        self.assertEqual(
            read_query("my RelayBrain notes", notes, today=today),
            {"kinds": ["personal"], "rules": ["R11"]},
        )
        self.assertEqual(
            read_query("moje prywatne notatki RelayHall", notes, today=today),
            {"kinds": ["polish", "personal"], "rules": ["R9", "R11"]},
        )
        # R12: Concept fallback
        self.assertEqual(
            read_query("architecture overview", notes, today=today),
            {"kinds": ["concept"], "rules": ["R12"]},
        )

    def test_query_rules_modes_and_driver_settings_validation(self):
        # Default mode is "label" even when omitted from config.json
        self.assertEqual(self.driver.query_rules, "label")
        ans_label, _ = self.search([
            hit(PROJ_PLAIN, round(2 / 61, 6), ("lexical", "semantic")),
            hit(SHARED, round(1.2 / 62, 6), ("lexical", "semantic")),
        ], sub="sub-C", q="Guardian rules")
        self.assertEqual(ans_label["reading"], {"kinds": ["exact-title"], "rules": ["R7"]})
        # In "label" mode, order is NOT changed (PROJ_PLAIN stays first).
        self.assertEqual([ref_path(r["ref"]) for r in ans_label["results"]], [PROJ_PLAIN, SHARED])

        # In "on" mode, R7 exact title moves SHARED first and records match.rules = ["R7"].
        self.driver.query_rules = "on"
        try:
            ans_on, rows_on = self.search([
                hit(PROJ_PLAIN, round(2 / 61, 6), ("lexical", "semantic")),
                hit(SHARED, round(1.2 / 62, 6), ("lexical", "semantic")),
            ], sub="sub-C", q="Guardian rules")
            self.assertEqual([ref_path(r["ref"]) for r in ans_on["results"]], [SHARED, PROJ_PLAIN])
            self.assertEqual(rows_on[SHARED]["match"].get("rules"), ["R7"])
        finally:
            self.driver.query_rules = "label"

        # In "off" mode, reading is omitted.
        self.driver.query_rules = "off"
        try:
            ans_off, _ = self.search([hit(SHARED, round(1.2 / 61, 6), ("lexical",))], sub="sub-C", q="Guardian rules")
            self.assertNotIn("reading", ans_off)
        finally:
            self.driver.query_rules = "label"

        # Config validation rejects invalid setting values and accepts valid ones.
        base_cfg = {"broker_url": "http://broker.invalid:8940", "credential_file": "/nonexistent/kf", "identity_map": MAP}
        drv = KnowledgeFabricDriver.from_config(
            self.c, "synthetic",
            {**base_cfg, "match": False, "query_rules": "on", "metadata_order": "on",
             "reranker": "shadow", "rating_thresholds": {"meaning": 0.65, "words": 0.5}},
            transport=self.broker,
        )
        drv.close()
        for bad_cfg in (
            {"match": "yes"},
            {"query_rules": "invalid"},
            {"metadata_order": "maybe"},
            {"reranker": "fast"},
            {"rating_thresholds": {"meaning": 1.5, "words": 0.5}},
            {"rating_thresholds": {"meaning": True, "words": 0.5}},
            {"rating_thresholds": [0.5, 0.5]},
        ):
            with self.assertRaises(ValueError, msg=repr(bad_cfg)):
                KnowledgeFabricDriver.from_config(self.c, "synthetic", {**base_cfg, **bad_cfg}, transport=self.broker)


if __name__ == "__main__":
    unittest.main()
