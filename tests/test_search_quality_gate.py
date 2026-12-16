"""Slice S3 (stand-alone design v0.2 section 5.3): the search-quality gate's set validation, scorer, verdict rule,
Report writer, and a fixture run of both sides through a fake core that speaks the core's search and get door."""
import hashlib
import importlib.util
import json
import os
import tempfile
import threading
import unittest
import urllib.parse
from fractions import Fraction
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "search_quality" / "questions.fixture.jsonl"
FIXTURE_SHA256 = "923e9426838560625a3c9326b3949b9a42043543d842d50d2620d0b1b5524fde"
SOURCE = "0b5e7f7e-1111-4222-8333-944455556666"
TOKEN = "rh_test_fixture.not-a-real-secret"


def _load():
    spec = importlib.util.spec_from_file_location("search_quality_gate", ROOT / "scripts" / "search_quality_gate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


g = _load()


def corpus(side):
    """Synthetic notes of the fixture set. Native bodies differ from the Fabric's (as governed links do), so the two
    sides have different digests for the same note."""
    out = {}
    for n in range(1, 61):
        for stem in ("note", "extra"):
            key = "kf:shared/fixture/%s-%02d.md" % (stem, n)
            words = "zebra lantern harbour %02d" % n if n <= 15 else "fixture topic %02d body" % n
            out[key] = "%s %s %s" % (side, stem, words)
    out["kf:shared/fixture/noise.md"] = side + " noise body"
    return out


def ref_map_doc():
    fab, nat = corpus("fabric"), corpus("native")
    rows = [{"kf_ref": k, "target_kind": "note", "kf_content_sha256": hashlib.sha256(fab[k].encode()).hexdigest(),
             "native_content_sha256": hashlib.sha256(nat[k].encode()).hexdigest()} for k in sorted(fab)]
    return {"format": g.REF_MAP_FORMAT, "deployment_id": "dep-fixture", "rows": rows}


class FakeCore:
    """The core's door as the gate uses it: POST /knowledge-queries, GET /knowledge-contents, GET /principals/me."""

    def __init__(self, side, ranking, caller="principal-1", partial=(), shared_words_for=(), coverage_override=None):
        self.side, self.ranking, self.caller, self.partial = side, ranking, caller, set(partial)
        self.coverage_override = coverage_override
        self.notes = corpus(side)
        for qid in shared_words_for:  # put the question's own word into the expected note's body
            key = "kf:shared/fixture/note-%s.md" % qid[1:]
            self.notes[key] += " meaning"
        self.auth, self.gets, self.searches = set(), 0, 0
        core = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, doc):
                raw = json.dumps(doc).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                core.auth.add(self.headers.get("Authorization"))
                url = urllib.parse.urlparse(self.path)
                if url.path == "/api/principals/me":
                    return self._send(200, {"principal": {"id": core.caller}})
                if url.path == "/api/knowledge-contents":
                    core.gets += 1
                    key = urllib.parse.parse_qs(url.query)["handle"][0][len("h:"):]
                    body = core.notes[key].encode()
                    import base64
                    return self._send(200, {"protocol_version": 2, "status": "content",
                                            "content_base64": base64.b64encode(body).decode(),
                                            "sha256": hashlib.sha256(body).hexdigest()})
                return self._send(404, {"error": "not found"})

            def do_POST(self):
                core.auth.add(self.headers.get("Authorization"))
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                core.searches += 1
                assert body["protocol_version"] == 2 and body["sources"] == [SOURCE] and body["limitPerSource"] == 10
                qid = core.qid_of[body["q"]]
                keys = core.ranking(qid)
                cov = {"consulted": [SOURCE], "answered": [SOURCE], "timedOut": [], "unavailable": [],
                       "refusedBySource": [],
                       "partialSources": [{"id": SOURCE, "reasons": ["embedder_disabled"]}] if qid in core.partial else []}
                if callable(core.coverage_override):
                    cov = core.coverage_override(qid, cov)
                results = [{"handle": "h:" + k, "noteId": "n:" + k, "title": k, "snippet": "", "score": 1.0}
                           for k in keys]
                return self._send(200, {"protocol_version": 2, "coverage": cov,
                                        "groups": [{"sourceId": SOURCE, "sourceSlug": "rb", "results": results}],
                                        "auditRef": "a"})

        questions, _ = g.load_set(FIXTURE)
        self.qid_of = {q["q"]: q["id"] for q in questions}
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return "http://127.0.0.1:%d/api" % self.server.server_address[1]

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def at_rank(rank, extra_rank=None):
    """Rankings: the expected note at `rank` (1-based) behind noise; for two-note questions the extra at extra_rank."""
    def ranking(qid):
        n = int(qid[1:])
        keys = ["kf:shared/fixture/note-%02d.md" % m for m in range(1, 61) if m != n][:10]
        r = rank(n) if callable(rank) else rank
        if r is not None:
            keys.insert(r - 1, "kf:shared/fixture/note-%02d.md" % n)
        if n % 10 == 0:
            er = extra_rank if extra_rank is not None else 2
            keys.insert(min(er, len(keys)) - 1, "kf:shared/fixture/extra-%02d.md" % n)
        return keys[:10]
    return ranking


class Harness:
    def __init__(self, test):
        self.dir = tempfile.TemporaryDirectory()
        test.addCleanup(self.dir.cleanup)
        self.path = Path(self.dir.name)
        self.token = self.path / "token"
        self.token.write_text(TOKEN + "\n", encoding="utf-8")
        os.chmod(self.token, 0o600)
        self.refmap = self.path / "refmap.json"
        self.refmap.write_text(json.dumps(ref_map_doc()), encoding="utf-8")

    def run(self, side, core, **kw):
        out = self.path / ("%s-run.json" % side)
        with core as api:
            argv = ["run", "--side", side, "--set", str(kw.get("set", FIXTURE)), "--set-sha256",
                    kw.get("sha", FIXTURE_SHA256), "--ref-map", str(kw.get("refmap", self.refmap)), "--api", api,
                    "--token-file", str(self.token), "--source", SOURCE, "--out", str(out)]
            rc = g.main(argv)
        return rc, out

    def compare(self, dial=8000):
        argv = ["compare", "--fabric", str(self.path / "fabric-run.json"), "--native",
                str(self.path / "native-run.json"), "--dial-ms", str(dial), "--out", str(self.path / "verdict.json"),
                "--report", str(self.path / "report.md")]
        rc = g.main(argv)
        return rc, json.loads((self.path / "verdict.json").read_text(encoding="utf-8"))


class QuestionSet(unittest.TestCase):
    def test_fixture_set_is_frozen_and_meets_the_design_defaults(self):
        self.assertEqual(g.sha256_file(FIXTURE), FIXTURE_SHA256)
        questions, problems = g.load_set(FIXTURE)
        summary = g.set_summary(FIXTURE, questions, problems)
        self.assertEqual((summary["questions"], summary["fabric_eval"], summary["board"], summary["meaning_only"]),
                         (60, 20, 40, 15))
        self.assertEqual(problems, [])
        self.assertEqual(g.DEFAULT_RULES, {"questions": 60, "fabric_eval_max": 20, "meaning_only_min": 15, "k": 10,
                                           "mrr_tolerance": "1/50"})

    def _bad(self, line):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as f:
            f.write(line + "\n")
        self.addCleanup(os.unlink, f.name)
        with self.assertRaises(g.GateError):
            g.load_set(f.name)

    def test_malformed_lines_are_refused(self):
        ok = {"id": "a", "q": "x", "expect": ["kf:a"], "origin": "board", "meaning_only": False}
        self._bad("not json")
        self._bad(json.dumps(dict(ok, extra=1)))
        self._bad(json.dumps({k: v for k, v in ok.items() if k != "origin"}))
        self._bad(json.dumps(dict(ok, id="bad id")))
        self._bad(json.dumps(ok) + "\n" + json.dumps(ok))
        self._bad(json.dumps(dict(ok, q="")))
        self._bad(json.dumps(dict(ok, expect=[])))
        self._bad(json.dumps(dict(ok, expect=["kf:a", "kf:b", "kf:c", "kf:d"])))
        self._bad(json.dumps(dict(ok, expect=["kf:a", "kf:a"])))
        self._bad(json.dumps(dict(ok, expect=["note/0123"])))
        self._bad(json.dumps(dict(ok, origin="web")))
        self._bad(json.dumps(dict(ok, meaning_only="yes")))
        self._bad("")

    def test_a_set_off_the_rules_loads_with_named_problems(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as f:
            for n in range(3):
                f.write(json.dumps({"id": "q%d" % n, "q": "x", "expect": ["kf:a"], "origin": "fabric-eval",
                                    "meaning_only": False}) + "\n")
        self.addCleanup(os.unlink, f.name)
        _, problems = g.load_set(f.name, {"fabric_eval_max": 2})
        self.assertEqual(len(problems), 3, problems)


class Scorer(unittest.TestCase):
    def test_recall_rr_and_percentile_are_exact(self):
        self.assertEqual(g.recall_at_k([1, None], 10), Fraction(1, 2))
        self.assertEqual(g.recall_at_k([11], 10), 0)
        self.assertEqual(g.reciprocal_rank_at_k([None, 3, 2], 10), Fraction(1, 2))
        self.assertEqual(g.reciprocal_rank_at_k([11], 10), 0)
        self.assertEqual(g.percentile([5, 1, 3, 2, 4], 50), 3)
        self.assertEqual(g.percentile(list(range(1, 101)), 95), 95)
        self.assertEqual(g.percentile([7], 95), 7)
        self.assertIsNone(g.percentile([], 95))
        rows = [{"ranks": [1], "meaning_only": True, "latency_ms": 10},
                {"ranks": [None, 2], "meaning_only": False, "latency_ms": 20}]
        m = g.score_rows(rows, 10)
        self.assertEqual((m["recall_at_k"], m["mrr_at_k"], m["meaning_only_recall_at_k"]),
                         (Fraction(3, 4), Fraction(3, 4), Fraction(1)))

    def test_shared_words_ignore_case_short_words_and_stopwords(self):
        self.assertEqual(g.shared_words("Where is the Lantern?", "a lantern of the harbour"), ["lantern"])
        self.assertEqual(g.shared_words("the of an", "the of an"), [])


def run_doc(side, recall, mrr, p95, **extra):
    doc = {"format": g.RUN_FORMAT, "side": side, "set_sha256": "s", "source": SOURCE, "k": 10,
           "rules": dict(g.DEFAULT_RULES), "caller": "p", "ref_map_sha256": "m", "set_problems": [], "questions": [],
           "metrics": {"recall_at_k": g.frac_out(recall), "mrr_at_k": g.frac_out(mrr),
                       "meaning_only_recall_at_k": g.frac_out(Fraction(1)), "p50_ms": 1, "p95_ms": p95}}
    doc.update(extra)
    return doc


class Verdict(unittest.TestCase):
    def test_boundaries_of_the_pass_rule(self):
        f = run_doc("fabric", Fraction(1, 2), Fraction(1, 2), 100)
        self.assertEqual(g.compare(f, run_doc("native", Fraction(1, 2), Fraction(12, 25), 8000), 8000)["result"],
                         "PASS")  # recall equal, MRR exactly 0.02 lower, p95 exactly the dial
        self.assertEqual(g.compare(f, run_doc("native", Fraction(1, 2) - Fraction(1, 600), Fraction(1), 1), 8000)
                         ["result"], "FAIL")
        self.assertEqual(g.compare(f, run_doc("native", Fraction(1, 2), Fraction(12, 25) - Fraction(1, 10**6), 1),
                                   8000)["result"], "FAIL")
        self.assertEqual(g.compare(f, run_doc("native", Fraction(1), Fraction(1), 8000.1), 8000)["result"], "FAIL")

    def test_runs_that_do_not_match_are_not_binding(self):
        f = run_doc("fabric", Fraction(1), Fraction(1), 1)
        for change in ({"set_sha256": "other"}, {"source": "other"}, {"caller": "other"}, {"caller": None},
                       {"ref_map_sha256": "other"}, {"rules": dict(g.DEFAULT_RULES, questions=10)},
                       {"set_problems": ["too small"]}):
            v = g.compare(f, run_doc("native", Fraction(1), Fraction(1), 1, **change), 8000)
            self.assertEqual(v["result"], "NOT BINDING", change)
            self.assertEqual(v["rule_result"], "PASS")
        with self.assertRaises(g.GateError):
            g.compare(f, run_doc("fabric", Fraction(1), Fraction(1), 1), 8000)

    def test_report_summary_fits_a_board_report(self):
        v = g.compare(run_doc("fabric", Fraction(1), Fraction(1), 1), run_doc("native", Fraction(1), Fraction(1), 1),
                      8000)
        text = g.render_report(v)
        summary = [line for line in text.splitlines() if line.startswith("Summary: ")][0]
        self.assertLessEqual(len(summary) - len("Summary: "), 500)
        self.assertIn("PASS", text)


class FixtureRun(unittest.TestCase):
    def test_both_sides_through_the_door_pass_and_the_token_never_leaks(self):
        h = Harness(self)
        fabric = FakeCore("fabric", at_rank(3))
        rc, out = h.run("fabric", fabric)
        self.assertEqual(rc, 0)
        native = FakeCore("native", at_rank(1))
        rc, out2 = h.run("native", native)
        self.assertEqual(rc, 0)
        self.assertEqual(fabric.auth | native.auth, {"Bearer " + TOKEN})
        run = json.loads(out2.read_text(encoding="utf-8"))
        self.assertEqual(run["metrics"]["recall_at_k"]["exact"], "1/1")
        self.assertEqual(run["metrics"]["mrr_at_k"]["exact"], "1/1")
        self.assertEqual(run["caller"], "principal-1")
        self.assertEqual(native.searches, 60)
        # resolution stops at the expected notes: native has them at the top (one get, two for two-note questions)
        self.assertEqual(run["gets"], 60 + 6)
        rc, verdict = h.compare()
        self.assertEqual((rc, verdict["result"]), (0, "PASS"), verdict["not_binding_reasons"])
        fab_run = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(fab_run["metrics"]["mrr_at_k"]["exact"], "7/20")  # 54 at rank 3, 6 with the extra at rank 2
        for path in h.path.iterdir():
            if path.name != "token":
                self.assertNotIn(TOKEN, path.read_text(encoding="utf-8"), path.name)

    def test_identity_is_the_side_digest_not_the_ref(self):
        h = Harness(self)
        # the native core serves the Fabric's bytes: the native digest never matches, so nothing is found
        native = FakeCore("native", at_rank(1))
        native.notes = corpus("fabric")
        h.run("fabric", FakeCore("fabric", at_rank(1)))
        h.run("native", native)
        rc, verdict = h.compare()
        self.assertEqual((rc, verdict["result"]), (1, "FAIL"))
        self.assertEqual(verdict["native"]["metrics"]["recall_at_k"]["exact"], "0/1")

    def test_a_worse_native_ranking_fails(self):
        h = Harness(self)
        h.run("fabric", FakeCore("fabric", at_rank(1)))
        h.run("native", FakeCore("native", at_rank(lambda n: None if n == 7 else 1)))
        rc, verdict = h.compare()
        self.assertEqual((rc, verdict["result"]), (1, "FAIL"))
        self.assertFalse(verdict["checks"]["recall"]["pass"])
        self.assertIn({"id": "q07", "fabric_ranks": [1], "native_ranks": [None]}, verdict["per_question"])

    def test_partial_answers_make_the_verdict_not_binding(self):
        h = Harness(self)
        h.run("fabric", FakeCore("fabric", at_rank(1)))
        h.run("native", FakeCore("native", at_rank(1), partial={"q20"}))
        rc, verdict = h.compare()
        self.assertEqual((rc, verdict["result"]), (4, "NOT BINDING"))
        self.assertTrue(any("q20: partial" in r for r in verdict["not_binding_reasons"]))

    def test_core_object_coverage_unavailable_and_policy_refusal_are_not_binding(self):
        self.assertEqual(
            g.coverage_status({"coverage": {"answered": [SOURCE], "unavailable": [{"id": SOURCE, "reason": "transport"}]}}, SOURCE),
            "unavailable",
        )
        self.assertEqual(
            g.coverage_status({"coverage": {"answered": [], "refusedByPolicy": [SOURCE]}}, SOURCE),
            "refused_by_policy",
        )
        self.assertEqual(
            g.coverage_status({"coverage": {"answered": [SOURCE], "partialSources": [{"id": SOURCE, "reasons": ["deadline"]}]}}, SOURCE),
            "partial",
        )
        self.assertEqual(
            g.coverage_status({"coverage": {"answered": [SOURCE], "truncatedResults": [{"id": SOURCE, "reason": "limit"}]}}, SOURCE),
            "partial",
        )
        h = Harness(self)
        h.run("fabric", FakeCore("fabric", at_rank(1)))
        h.run("native", FakeCore("native", at_rank(1), coverage_override=lambda qid, cov: (
            {**cov, "answered": [], "unavailable": [{"id": SOURCE, "reason": "transport"}]} if qid == "q10" else cov
        )))
        rc, verdict = h.compare()
        self.assertEqual((rc, verdict["result"]), (4, "NOT BINDING"))
        self.assertTrue(any("q10: unavailable" in r for r in verdict["not_binding_reasons"]), verdict)

    def test_different_callers_make_the_verdict_not_binding(self):
        h = Harness(self)
        h.run("fabric", FakeCore("fabric", at_rank(1), caller="principal-1"))
        h.run("native", FakeCore("native", at_rank(1), caller="principal-2"))
        self.assertEqual(h.compare()[1]["result"], "NOT BINDING")

    def test_an_unmapped_expected_ref_makes_the_verdict_not_binding(self):
        h = Harness(self)
        doc = ref_map_doc()
        doc["rows"] = [r for r in doc["rows"] if r["kf_ref"] != "kf:shared/fixture/note-33.md"]
        h.refmap.write_text(json.dumps(doc), encoding="utf-8")
        h.run("fabric", FakeCore("fabric", at_rank(1)))
        h.run("native", FakeCore("native", at_rank(1)))
        verdict = h.compare()[1]
        self.assertEqual(verdict["result"], "NOT BINDING")
        self.assertTrue(any("q33" in r and "ref map" in r for r in verdict["not_binding_reasons"]))

    def test_a_false_meaning_only_claim_is_a_set_defect(self):
        h = Harness(self)
        native = FakeCore("native", at_rank(1), shared_words_for={"q04"})
        doc = ref_map_doc()
        for row in doc["rows"]:
            row["native_content_sha256"] = hashlib.sha256(native.notes[row["kf_ref"]].encode()).hexdigest()
        h.refmap.write_text(json.dumps(doc), encoding="utf-8")
        h.run("fabric", FakeCore("fabric", at_rank(1)))
        h.run("native", native)
        verdict = h.compare()[1]
        self.assertEqual(verdict["result"], "NOT BINDING")
        self.assertTrue(any("q04 is marked meaning-only" in r for r in verdict["not_binding_reasons"]))

    def test_notes_with_identical_bytes_are_named_ambiguous(self):
        h = Harness(self)
        doc = ref_map_doc()
        first = next(r for r in doc["rows"] if r["kf_ref"] == "kf:shared/fixture/note-01.md")
        doc["rows"].append(dict(first, kf_ref="kf:shared/fixture/twin.md"))
        h.refmap.write_text(json.dumps(doc), encoding="utf-8")
        h.run("fabric", FakeCore("fabric", at_rank(1)))
        h.run("native", FakeCore("native", at_rank(1)))
        verdict = h.compare()[1]
        self.assertEqual(verdict["result"], "NOT BINDING")
        self.assertTrue(any("question q01" in r and "identical" in r for r in verdict["not_binding_reasons"]),
                        verdict["not_binding_reasons"])

    def test_refusals_before_any_call(self):
        h = Harness(self)
        core = FakeCore("native", at_rank(1))
        rc, _ = h.run("native", core, sha="0" * 64)
        self.assertEqual(rc, 2)
        self.assertEqual(core.searches, 0)
        bad = h.path / "bad-map.json"
        bad.write_text(json.dumps({"format": "other", "rows": []}), encoding="utf-8")
        core = FakeCore("native", at_rank(1))
        self.assertEqual(h.run("native", core, refmap=bad)[0], 2)
        if os.name == "posix":
            os.chmod(h.token, 0o644)
            core = FakeCore("native", at_rank(1))
            self.assertEqual(h.run("native", core)[0], 2)
            self.assertEqual(core.searches, 0)


if __name__ == "__main__":
    unittest.main()
