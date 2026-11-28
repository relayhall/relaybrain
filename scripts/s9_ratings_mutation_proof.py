"""Mutation proof for search ratings (knowledge views S9, card 9d12548f).

Each mutant is applied to a COPY of src/ (the anchor must match exactly once, so a stale anchor fails loudly rather
than proving nothing), the ratings suite runs against the copy, and the named tests must fail. A control run of the
unmutated tree must pass first. Run from the repository root: python scripts/s9_ratings_mutation_proof.py
"""
import pathlib, re, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SUITE = "test_search_ratings.py"
MUTANTS = [
    ("the bar from this service's raw RRF instead of the broker's score", "service.py",
     'out={"explain":dict(note["explain"])}',
     'out={"explain":{**note["explain"],**({"sourceScore":score} if "sourceScore" in note["explain"] else {})}}',
     {"test_a_canonical_hit_found_first_by_both_legs_fills_the_bar", "test_one_leg_at_rank_one_fills_half_the_bar"}),
    ("the new value put in score", "service.py",
     "item.update(ratings(ref,score,rankings,legs,noted.get(ref)))",
     'item.update(ratings(ref,score,rankings,legs,noted.get(ref)));item["score"]=item.get("explain",{}).get("sourceScore",score)',
     {"test_contract_score_keeps_its_meaning_and_the_new_fields_are_additive"}),
    ("link a newer version without asking whether the caller may read it", "service.py",
     "                    row,_=self._row(ref,self.guardian.scope(a,op),f)\n"
     "                    if not admits(self.guardian.scope(a,op),row) or time.monotonic()>=deadline:continue\n",
     "                    row=(store.base_ids[\"sources\"],None,None,None,None,\"x\")\n",
     {"test_superseded_to_an_unreadable_newer_version_is_the_word_only"}),
    ("a single ranking gets a bar", "service.py",
     "    if ran>=2:explain.update(",
     "    if ran>=1:explain.update(",
     {"test_a_single_ranking_source_shows_no_bar"}),
    ("a lexical-scan fallback is scored as RRF", "drivers/fabric.py",
     '    if data.get("fallback") is not None:\n        return None\n',
     "",
     {"test_no_bar_when_the_broker_score_is_not_of_the_rrf_family"}),
    ("older versions always asked for", "drivers/fabric.py",
     "        if include_superseded:\n            body[\"include_superseded\"] = True\n",
     "        body[\"include_superseded\"] = True\n",
     {"test_older_versions_are_asked_for_only_on_request"}),
    ("a score above the best possible trusted", "drivers/fabric.py",
     "score <= score_max(legs) * (1 + 1e-6)",
     "score >= 0",
     {"test_no_bar_when_the_broker_score_is_not_of_the_rrf_family"}),
]


def run(src):
    env = {"PYTHONPATH": str(src) + ":" + str(ROOT / "tests"), "PATH": "/usr/bin:/bin", "TMPDIR": "/tmp"}
    proc = subprocess.run([sys.executable, "-m", "unittest", "-v", SUITE.removesuffix(".py")], cwd=ROOT / "tests",
                          env=env, capture_output=True, text=True, timeout=600)
    failed = set(re.findall(r"^(test_\w+) \([\w.]+\) \.\.\. (?:FAIL|ERROR)", proc.stderr, re.M))
    return proc.returncode, failed, proc.stderr


def main():
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp) / "src"
        shutil.copytree(ROOT / "src", base)
        code, failed, log = run(base)
        print(f"control: exit {code}, failed {sorted(failed)}")
        if code != 0:
            print(log[-3000:])
            return 1
        bad = 0
        for name, rel, anchor, replacement, expected in MUTANTS:
            copy = pathlib.Path(tmp) / "m"
            shutil.rmtree(copy, ignore_errors=True)
            shutil.copytree(ROOT / "src", copy)
            path = copy / "relaybrain" / rel
            text = path.read_text()
            if text.count(anchor) != 1:
                print(f"ANCHOR {name}: matched {text.count(anchor)} times")
                bad += 1
                continue
            path.write_text(text.replace(anchor, replacement, 1))
            code, failed, log = run(copy)
            killed = code != 0 and expected <= failed
            print(f"{'KILLED' if killed else 'SURVIVED'} {name}: exit {code}, failed {sorted(failed)}")
            if not killed:
                bad += 1
                print(log[-2000:])
        print(f"{len(MUTANTS) - bad}/{len(MUTANTS)} mutants killed by their named tests")
        return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
