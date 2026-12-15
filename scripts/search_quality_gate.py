"""The binding search-quality gate (stand-alone design v0.2 section 5.3, slice S3; success criterion 2).

    search_quality_gate.py freeze  --set questions.jsonl
    search_quality_gate.py run     --side fabric|native --set questions.jsonl --set-sha256 <hex> --ref-map map.json \
                                   --api <core API base URL> --token-file <file> --source <knowledge source id> \
                                   --out run.json [--timeout-ms 8000] [--ca-file pem]
    search_quality_gate.py compare --fabric fabric-run.json --native native-run.json --dial-ms <core search dial> \
                                   --out verdict.json --report report.md

Two runs on the SAME imported corpus, the same caller and the same question set, through the core's search door
(POST /knowledge-queries, protocol 2): one while RelayBrain still serves notes from the Fabric (today's production
path, hybrid inside the Fabric), one after the switch to native hybrid (lexical + vector, service-side RRF). The core
never emits a raw ref (only sealed handles), so a hit is identified by the content digest its get answer carries
(GET /knowledge-contents?handle=..., field sha256): on the Fabric side the expected digest is the Fabric's
(rb_import.ref_map.kf_content_sha256), on the native side the mapped native note's (native_content_sha256). Hits are
resolved in rank order and resolution stops once every expected note of the question is found, so a question costs
one search and at most `--limit` gets.

The question set is a JSONL file frozen by its sha256 (the Report carries it). One line per question:
  {"id": "q01", "q": "...", "expect": ["kf:..."], "origin": "fabric-eval" | "board", "meaning_only": true|false}
Design defaults (section 5.3): 60 questions, at most 20 from the Fabric's own retrieval-eval set, at least 15
meaning-only, 1-3 expected notes each, named by kf ref. A set or a rule that differs from the defaults still runs, but
its verdict is NOT BINDING. The real set names notes of a live vault: it is user data and is never committed; only
the synthetic fixture under tests/fixtures/search_quality/ is.

Metrics per side: recall@10, MRR@10, meaning-only recall@10, p50/p95 search latency (client wall time). Pass rule
(Q1 default): native recall@10 >= Fabric recall@10, native MRR@10 >= Fabric MRR@10 - 0.02, native p95 <= the core's
search dial. Recall and MRR are exact fractions, so the boundaries are exact. A run in which any question was not
answered by the source, was answered partially (for example the keyword fallback when the embedder is down), errored,
or names a kf ref missing from the ref map is NOT BINDING: the gate must measure what its name says. Two mapped
notes with identical bytes cannot be told apart by digest, so an expected note that has a byte-identical twin is
named ambiguous (NOT BINDING). A meaning-only question whose found answer shares a word with the question is a set
defect and also makes the verdict NOT BINDING.

The ref-map file is an export of rb_import.ref_map (migration 0033, slice S4):
  {"format": "relaybrain-ref-map-export/1", "deployment_id": "...",
   "rows": [{"kf_ref": "kf:...", "target_kind": "note", "kf_content_sha256": "<hex>",
             "native_content_sha256": "<hex>"}]}
It reads the core only (search and get); it writes nothing anywhere but its own output files. The token file is read,
sent as a Bearer header and never printed.
"""
import argparse
import base64
import hashlib
import json
import math
import os
import re
import ssl
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from fractions import Fraction

SET_FORMAT = "relaybrain-search-quality-set/1"
RUN_FORMAT = "relaybrain-search-quality-run/1"
VERDICT_FORMAT = "relaybrain-search-quality-verdict/1"
REF_MAP_FORMAT = "relaybrain-ref-map-export/1"
DESIGN = "RelayBrain stand-alone design v0.2 section 5.3"

DEFAULT_RULES = {"questions": 60, "fabric_eval_max": 20, "meaning_only_min": 15, "k": 10,
                 "mrr_tolerance": "1/50"}
ORIGINS = ("fabric-eval", "board")
SIDES = ("fabric", "native")
SIDE_DIGEST = {"fabric": "kf_content_sha256", "native": "native_content_sha256"}
ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
WORD_RE = re.compile(r"[^\W_]{3,}", re.UNICODE)
# Words too common to count as "shared" for the meaning-only claim (English function words only).
STOPWORDS = frozenset("""
the and for are but not you all any can had her was one our out his has how its may new now old see two who did
get let say she too use way why with that this from they them then than what when where which while will would
there their these those have been were into over also just more most some such only very about after again
before being both each few other same should does doing your yours here
""".split())


class GateError(Exception):
    """A refusal with a named reason (exit status 2)."""


# ---------------------------------------------------------------- question set

def sha256_file(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def load_set(path, rules=None):
    """Parse and validate a question set. Returns (questions, problems): problems are departures from the rules,
    which make a verdict NOT BINDING; a malformed line is refused outright."""
    rules = dict(DEFAULT_RULES, **(rules or {}))
    questions, seen = [], set()
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                q = json.loads(line)
            except ValueError:
                raise GateError("question set line %d is not JSON" % number) from None
            if not isinstance(q, dict) or set(q) != {"id", "q", "expect", "origin", "meaning_only"}:
                raise GateError("question set line %d: keys must be id, q, expect, origin, meaning_only" % number)
            if not isinstance(q["id"], str) or not ID_RE.match(q["id"]) or q["id"] in seen:
                raise GateError("question set line %d: id missing, malformed or repeated" % number)
            if not isinstance(q["q"], str) or not 1 <= len(q["q"]) <= 1024 or not q["q"].strip():
                raise GateError("question set line %d: q must be 1-1024 characters" % number)
            expect = q["expect"]
            if (not isinstance(expect, list) or not 1 <= len(expect) <= 3 or len(set(expect)) != len(expect)
                    or not all(isinstance(r, str) and r.startswith("kf:") and len(r) > 3 for r in expect)):
                raise GateError("question set line %d: expect must be 1-3 distinct kf refs" % number)
            if q["origin"] not in ORIGINS:
                raise GateError("question set line %d: origin must be one of %s" % (number, ", ".join(ORIGINS)))
            if not isinstance(q["meaning_only"], bool):
                raise GateError("question set line %d: meaning_only must be true or false" % number)
            seen.add(q["id"])
            questions.append(q)
    if not questions:
        raise GateError("question set is empty")
    problems = []
    if len(questions) != rules["questions"]:
        problems.append("set has %d questions, the rule says %d" % (len(questions), rules["questions"]))
    fe = sum(1 for q in questions if q["origin"] == "fabric-eval")
    if fe > rules["fabric_eval_max"]:
        problems.append("set has %d fabric-eval questions, the rule allows %d" % (fe, rules["fabric_eval_max"]))
    mo = sum(1 for q in questions if q["meaning_only"])
    if mo < rules["meaning_only_min"]:
        problems.append("set has %d meaning-only questions, the rule needs %d" % (mo, rules["meaning_only_min"]))
    return questions, problems


def set_summary(path, questions, problems):
    return {"format": SET_FORMAT, "sha256": sha256_file(path), "questions": len(questions),
            "fabric_eval": sum(1 for q in questions if q["origin"] == "fabric-eval"),
            "board": sum(1 for q in questions if q["origin"] == "board"),
            "meaning_only": sum(1 for q in questions if q["meaning_only"]),
            "expected_notes": sum(len(q["expect"]) for q in questions), "rule_problems": problems}


def load_ref_map(path):
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)
    if not isinstance(doc, dict) or doc.get("format") != REF_MAP_FORMAT or not isinstance(doc.get("rows"), list):
        raise GateError("ref map is not a %s export" % REF_MAP_FORMAT)
    out = {}
    for row in doc["rows"]:
        if not isinstance(row, dict) or not isinstance(row.get("kf_ref"), str) or row["kf_ref"] in out:
            raise GateError("ref map row malformed or repeated")
        for key in SIDE_DIGEST.values():
            if row.get(key) is not None and not (isinstance(row[key], str) and HEX64.match(row[key])):
                raise GateError("ref map row %s: %s is not a sha256" % (row["kf_ref"], key))
        out[row["kf_ref"]] = row
    return doc.get("deployment_id"), out


# ---------------------------------------------------------------- scoring (pure)

def first_rank(ranks):
    found = [r for r in ranks if r is not None]
    return min(found) if found else None


def recall_at_k(ranks, k):
    """Fraction of the expected notes found at rank <= k (ranks are 1-based; None = not found)."""
    return Fraction(sum(1 for r in ranks if r is not None and r <= k), len(ranks))


def reciprocal_rank_at_k(ranks, k):
    r = first_rank([x for x in ranks if x is not None and x <= k])
    return Fraction(1, r) if r is not None else Fraction(0)


def percentile(values, pct):
    """Nearest-rank percentile (no interpolation): the smallest value with at least pct% of values at or below it."""
    if not values:
        return None
    ordered = sorted(values)
    index = max(1, math.ceil(pct / 100.0 * len(ordered)))
    return ordered[index - 1]


def mean(fractions):
    fractions = list(fractions)
    return sum(fractions, Fraction(0)) / len(fractions) if fractions else Fraction(0)


def score_rows(rows, k):
    """Side metrics from per-question rows (each with ranks, meaning_only, latency_ms)."""
    recalls = [recall_at_k(r["ranks"], k) for r in rows]
    rrs = [reciprocal_rank_at_k(r["ranks"], k) for r in rows]
    mo = [recall_at_k(r["ranks"], k) for r in rows if r["meaning_only"]]
    lat = [r["latency_ms"] for r in rows if r.get("latency_ms") is not None]
    return {"recall_at_k": mean(recalls), "mrr_at_k": mean(rrs), "meaning_only_recall_at_k": mean(mo),
            "meaning_only_questions": len(mo), "p50_ms": percentile(lat, 50), "p95_ms": percentile(lat, 95)}


def words(text):
    return {w for w in (m.group(0).casefold() for m in WORD_RE.finditer(text)) if w not in STOPWORDS}


def shared_words(question, content):
    return sorted(words(question) & words(content))


# ---------------------------------------------------------------- the core door

class Core:
    def __init__(self, api, token, ca_file=None, timeout=30.0):
        parsed = urllib.parse.urlparse(api)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise GateError("--api must be an http(s) URL")
        self.api = api.rstrip("/")
        self._token = token
        self.timeout = timeout
        self.context = ssl.create_default_context(cafile=ca_file) if parsed.scheme == "https" else None

    def _call(self, method, path, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.api + path, data=data, method=method)
        req.add_header("Authorization", "Bearer " + self._token)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.context) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8") or "null")
        except urllib.error.HTTPError as exc:
            try:
                payload = json.loads(exc.read().decode("utf-8") or "null")
            except ValueError:
                payload = None
            return exc.code, payload

    def whoami(self):
        status, body = self._call("GET", "/principals/me")
        if status != 200 or not isinstance(body, dict):
            return None
        principal = body.get("principal") if isinstance(body.get("principal"), dict) else body
        return principal.get("id") if isinstance(principal.get("id"), str) else None

    def search(self, q, source, limit, timeout_ms):
        body = {"protocol_version": 2, "q": q, "sources": [source], "limitPerSource": limit, "timeoutMs": timeout_ms}
        return self._call("POST", "/knowledge-queries", body)

    def get(self, handle):
        return self._call("GET", "/knowledge-contents?" + urllib.parse.urlencode({"handle": handle}))


def read_token(path):
    st = os.stat(path)
    if os.name == "posix" and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise GateError("token file must be readable by its owner only (chmod 600)")
    with open(path, encoding="utf-8") as handle:
        token = handle.read().strip()
    if not token or any(c.isspace() for c in token):
        raise GateError("token file must hold exactly one credential")
    return token


def _coverage_contains(entries, source):
    return any(
        entry == source or (isinstance(entry, dict) and (entry.get("id") == source or entry.get("sourceId") == source))
        for entry in (entries or ())
    )


def coverage_status(answer, source):
    cov = answer.get("coverage") if isinstance(answer, dict) else None
    if not isinstance(cov, dict):
        return "invalid"
    for key, status in (("timedOut", "timed_out"), ("unavailable", "unavailable"),
                        ("refusedBySource", "refused_by_source"), ("refusedByPolicy", "refused_by_policy"),
                        ("invalidResults", "invalid")):
        if _coverage_contains(cov.get(key), source):
            return status
    if not _coverage_contains(cov.get("answered"), source):
        return "not_answered"
    if _coverage_contains(cov.get("partialSources"), source) or _coverage_contains(cov.get("truncatedResults"), source):
        return "partial"
    return "answered"


def source_results(answer, source):
    for group in answer.get("groups") or ():
        if isinstance(group, dict) and group.get("sourceId") == source:
            return [r for r in group.get("results") or () if isinstance(r, dict) and isinstance(r.get("handle"), str)]
    return []


def content_text(answer):
    if not isinstance(answer, dict):
        return ""
    if isinstance(answer.get("content_base64"), str):
        try:
            return base64.b64decode(answer["content_base64"]).decode("utf-8", "replace")
        except ValueError:
            return ""
    return answer["content"] if isinstance(answer.get("content"), str) else ""


def run_side(core, side, questions, ref_map, source, k, timeout_ms, clock=time.monotonic):
    rows, cache, gets = [], {}, 0
    holders = {}
    for row in ref_map.values():
        if row.get(SIDE_DIGEST[side]) is not None:
            holders[row[SIDE_DIGEST[side]]] = holders.get(row[SIDE_DIGEST[side]], 0) + 1
    for q in questions:
        expected = {}
        unmapped, ambiguous = [], []
        for kf_ref in q["expect"]:
            row = ref_map.get(kf_ref)
            digest = row.get(SIDE_DIGEST[side]) if row else None
            if digest is None:
                unmapped.append(kf_ref)
            else:
                expected[kf_ref] = digest
                if holders[digest] > 1:
                    ambiguous.append(kf_ref)
        started = clock()
        status_code, answer = core.search(q["q"], source, k, timeout_ms)
        latency_ms = round((clock() - started) * 1000.0, 1)
        row = {"id": q["id"], "origin": q["origin"], "meaning_only": q["meaning_only"], "latency_ms": latency_ms,
               "unmapped": unmapped, "ambiguous": ambiguous, "ranks": [None] * len(q["expect"]), "gets": 0,
               "shared_words": []}
        if status_code != 200 or not isinstance(answer, dict):
            row["status"] = "error_http_%s" % status_code
            rows.append(row)
            continue
        row["status"] = coverage_status(answer, source)
        results = source_results(answer, source)[:k]
        row["hits"] = len(results)
        want = {digest: [i for i, ref in enumerate(q["expect"]) if expected.get(ref) == digest]
                for digest in set(expected.values())}
        for rank, hit in enumerate(results, 1):
            if all(row["ranks"][i] is not None for idx in want.values() for i in idx):
                break
            key = hit.get("noteId") or hit["handle"]
            if key not in cache:
                code, got = core.get(hit["handle"])
                gets += 1
                row["gets"] += 1
                digest = got.get("sha256") if code == 200 and isinstance(got, dict) else None
                cache[key] = (digest, content_text(got) if code == 200 else "")
            digest, text = cache[key]
            for i in want.get(digest, ()):
                if row["ranks"][i] is None:
                    row["ranks"][i] = rank
                    if q["meaning_only"]:
                        row["shared_words"] = sorted(set(row["shared_words"]) | set(shared_words(q["q"], text)))
        rows.append(row)
    return rows, gets


# ---------------------------------------------------------------- outputs

def frac_out(value):
    return {"value": round(float(value), 4), "exact": "%d/%d" % (value.numerator, value.denominator)}


def frac_in(value):
    num, den = value["exact"].split("/")
    return Fraction(int(num), int(den))


def run_defects(run):
    out = []
    for row in run["questions"]:
        if row["status"] != "answered":
            out.append("%s side, question %s: %s" % (run["side"], row["id"], row["status"]))
        if row["unmapped"]:
            out.append("%s side, question %s: %d expected kf ref(s) missing from the ref map"
                       % (run["side"], row["id"], len(row["unmapped"])))
        if row.get("ambiguous"):
            out.append("%s side, question %s: %d expected note(s) have bytes identical to another mapped note"
                       % (run["side"], row["id"], len(row["ambiguous"])))
        if row["meaning_only"] and row["shared_words"]:
            out.append("question %s is marked meaning-only but its found answer shares %d word(s) with it"
                       % (row["id"], len(row["shared_words"])))
    return out


def compare(fabric, native, dial_ms):
    reasons = []
    for run, side in ((fabric, "fabric"), (native, "native")):
        if run.get("format") != RUN_FORMAT or run.get("side") != side:
            raise GateError("the %s run file is not a %s %s run" % (side, RUN_FORMAT, side))
    for key in ("set_sha256", "source", "k", "rules"):
        if fabric.get(key) != native.get(key):
            reasons.append("the two runs differ in %s" % key)
    if fabric.get("caller") is None or fabric.get("caller") != native.get("caller"):
        reasons.append("the two runs were not made by the same, identified caller")
    if fabric.get("ref_map_sha256") != native.get("ref_map_sha256"):
        reasons.append("the two runs used different ref maps")
    rules = native.get("rules") or {}
    if rules != DEFAULT_RULES:
        reasons.append("the rules differ from the design defaults")
    reasons += list(native.get("set_problems") or ()) + run_defects(fabric) + run_defects(native)
    f, n = fabric["metrics"], native["metrics"]
    tolerance = Fraction(rules.get("mrr_tolerance", DEFAULT_RULES["mrr_tolerance"]))
    checks = {
        "recall": {"rule": "native recall@k >= fabric recall@k",
                   "pass": frac_in(n["recall_at_k"]) >= frac_in(f["recall_at_k"])},
        "mrr": {"rule": "native MRR@k >= fabric MRR@k - %s" % tolerance,
                "pass": frac_in(n["mrr_at_k"]) >= frac_in(f["mrr_at_k"]) - tolerance},
        "p95": {"rule": "native p95 <= search dial %s ms" % dial_ms,
                "pass": n["p95_ms"] is not None and n["p95_ms"] <= dial_ms},
    }
    passed = all(c["pass"] for c in checks.values())
    if reasons:
        result = "NOT BINDING"
    else:
        result = "PASS" if passed else "FAIL"
    return {"format": VERDICT_FORMAT, "design": DESIGN, "result": result, "rule_result": "PASS" if passed else "FAIL",
            "not_binding_reasons": reasons, "checks": checks, "dial_ms": dial_ms,
            "set_sha256": native.get("set_sha256"),
            "source": native.get("source"), "k": native.get("k"),
            "fabric": {"metrics": f, "run_sha256": fabric.get("_sha256"), "started_at": fabric.get("started_at")},
            "native": {"metrics": native["metrics"], "run_sha256": native.get("_sha256"),
                       "started_at": native.get("started_at")},
            "per_question": [
                {"id": a["id"], "fabric_ranks": a["ranks"], "native_ranks": b["ranks"]}
                for a, b in zip(fabric["questions"], native["questions"]) if a["ranks"] != b["ranks"]]}


def render_report(verdict):
    f, n = verdict["fabric"]["metrics"], verdict["native"]["metrics"]
    summary = ("Search-quality gate (design 5.3): %s. Native recall@%s %s vs Fabric %s; MRR %s vs %s; native p95 %s ms"
               " (dial %s ms). Set sha256 %s." % (
                   verdict["result"], verdict["k"], n["recall_at_k"]["value"], f["recall_at_k"]["value"],
                   n["mrr_at_k"]["value"], f["mrr_at_k"]["value"], n["p95_ms"], verdict["dial_ms"],
                   (verdict["set_sha256"] or "?")[:12]))
    lines = ["# Search-quality gate: %s" % verdict["result"], "", "Summary: " + summary[:500], "",
             "| metric | Fabric hybrid | native hybrid |", "|---|---|---|"]
    for key, label in (("recall_at_k", "recall@k"), ("mrr_at_k", "MRR@k"),
                       ("meaning_only_recall_at_k", "meaning-only recall@k")):
        lines.append("| %s | %s (%s) | %s (%s) |" % (label, f[key]["value"], f[key]["exact"], n[key]["value"],
                                                    n[key]["exact"]))
    lines.append("| p50 ms | %s | %s |" % (f["p50_ms"], n["p50_ms"]))
    lines.append("| p95 ms | %s | %s |" % (f["p95_ms"], n["p95_ms"]))
    lines += ["", "Checks:"]
    for name, check in verdict["checks"].items():
        lines.append("- %s: %s (%s)" % (name, "pass" if check["pass"] else "FAIL", check["rule"]))
    if verdict["not_binding_reasons"]:
        lines += ["", "Not binding because:"] + ["- " + r for r in verdict["not_binding_reasons"]]
    lines += ["", "Questions whose ranks differ (ids only): %d" % len(verdict["per_question"])]
    for row in verdict["per_question"]:
        lines.append("- %s: Fabric %s, native %s" % (row["id"], row["fabric_ranks"], row["native_ranks"]))
    lines += ["", "Set sha256 `%s`; source `%s`; Fabric run sha256 `%s`; native run sha256 `%s`." % (
        verdict["set_sha256"], verdict["source"], verdict["fabric"]["run_sha256"], verdict["native"]["run_sha256"])]
    return "\n".join(lines) + "\n"


def write_json(path, doc):
    raw = (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    with open(path, "wb") as handle:
        handle.write(raw)
    return hashlib.sha256(raw).hexdigest()


def read_run(path):
    with open(path, "rb") as handle:
        raw = handle.read()
    doc = json.loads(raw)
    doc["_sha256"] = hashlib.sha256(raw).hexdigest()
    return doc


def _utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def cmd_freeze(args):
    questions, problems = load_set(args.set)
    print(json.dumps(set_summary(args.set, questions, problems), indent=2, sort_keys=True))
    return 0


def cmd_run(args, core_factory=Core):
    actual = sha256_file(args.set)
    if actual != args.set_sha256.lower():
        raise GateError("question set sha256 is %s, not the frozen %s" % (actual, args.set_sha256))
    questions, problems = load_set(args.set)
    deployment, ref_map = load_ref_map(args.ref_map)
    core = core_factory(args.api, read_token(args.token_file), args.ca_file)
    k = DEFAULT_RULES["k"]
    started = _utc()
    rows, gets = run_side(core, args.side, questions, ref_map, args.source, k, args.timeout_ms)
    metrics = score_rows(rows, k)
    doc = {"format": RUN_FORMAT, "design": DESIGN, "side": args.side, "started_at": started, "ended_at": _utc(),
           "set_sha256": actual, "set_problems": problems, "rules": dict(DEFAULT_RULES), "k": k,
           "source": args.source, "caller": core.whoami(), "deployment_id": deployment,
           "ref_map_sha256": sha256_file(args.ref_map), "timeout_ms": args.timeout_ms, "gets": gets,
           "metrics": {key: (frac_out(v) if isinstance(v, Fraction) else v) for key, v in metrics.items()},
           "questions": rows}
    digest = write_json(args.out, doc)
    print("%s run: %d questions, recall@%d %s, MRR %s, p95 %s ms, %d gets, defects %d; wrote %s (sha256 %s)" % (
        args.side, len(rows), k, doc["metrics"]["recall_at_k"]["value"], doc["metrics"]["mrr_at_k"]["value"],
        metrics["p95_ms"], gets, len(run_defects(doc)), args.out, digest))
    return 0


def cmd_compare(args):
    verdict = compare(read_run(args.fabric), read_run(args.native), args.dial_ms)
    digest = write_json(args.out, verdict)
    with open(args.report, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render_report(verdict))
    print("RESULT %s (rule %s); verdict %s sha256 %s" % (verdict["result"], verdict["rule_result"], args.out, digest))
    return {"PASS": 0, "FAIL": 1}.get(verdict["result"], 4)


def parser():
    p = argparse.ArgumentParser(prog="search_quality_gate.py", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="command", required=True)
    f = sub.add_parser("freeze", help="validate a question set and print its sha256 and counts")
    f.add_argument("--set", required=True)
    r = sub.add_parser("run", help="one side's run through the core's search door")
    r.add_argument("--side", required=True, choices=SIDES)
    r.add_argument("--set", required=True)
    r.add_argument("--set-sha256", required=True)
    r.add_argument("--ref-map", required=True)
    r.add_argument("--api", required=True)
    r.add_argument("--token-file", required=True)
    r.add_argument("--source", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--timeout-ms", type=int, default=8000)
    r.add_argument("--ca-file")
    c = sub.add_parser("compare", help="the verdict and the Report text from two runs")
    c.add_argument("--fabric", required=True)
    c.add_argument("--native", required=True)
    c.add_argument("--dial-ms", type=float, required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--report", required=True)
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        return {"freeze": cmd_freeze, "run": cmd_run, "compare": cmd_compare}[args.command](args)
    except (GateError, OSError, ValueError) as exc:
        print("refused: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
