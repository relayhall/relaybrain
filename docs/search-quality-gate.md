# Search-quality gate (stand-alone design v0.2 section 5.3, slice S3)

`scripts/search_quality_gate.py` decides whether native hybrid search (lexical + vector, service-side RRF) is good
enough to replace the Fabric's hybrid search before notes move (act B). It is a script, not a runtime change: it
reads the core's search and get doors with one caller's credential and writes only its own output files.

## The question set

A JSONL file, one question per line, frozen by its sha256:

```
{"id": "q01", "q": "...", "expect": ["kf:..."], "origin": "board", "meaning_only": true}
```

- 60 questions: at most 20 from the Fabric's own retrieval-eval set (`origin: fabric-eval`), the rest written from
  real board use (`origin: board`);
- 1-3 expected notes per question, named by their Fabric ref (`kf:...`);
- at least 15 `meaning_only` questions: no word of the question appears in its answer. The run checks this claim on
  every answer it finds and names a question whose claim is false.

The real set names notes of a live vault. It is user data: keep it beside the deployment, never in this tree. Only
the synthetic fixture `tests/fixtures/search_quality/questions.fixture.jsonl` is committed (its sha256 is pinned in
`tests/test_search_quality_gate.py`). `freeze` prints a set's sha256 and counts and names any departure from the
rules above:

```
python3 scripts/search_quality_gate.py freeze --set questions.jsonl
```

## The ref map

The core never emits a raw ref, only sealed handles. A hit is identified by the content digest its get answer
carries: on the Fabric side the Fabric's digest of the note, on the native side the imported native note's. Both
come from `rb_import.ref_map` (migration 0033, written by `relaybrain-import-vault`), exported as:

```
{"format": "relaybrain-ref-map-export/1", "deployment_id": "...",
 "rows": [{"kf_ref": "kf:...", "target_kind": "note", "kf_content_sha256": "<hex>", "native_content_sha256": "<hex>"}]}
```

The export is the `mappings()` read of the parity check's read-only reader (`vault_parity.PgReader`) written as
JSON. Two mapped notes with identical bytes cannot be told apart, so an expected note with a byte-identical twin
makes the verdict NOT BINDING.

## Two runs and a verdict

Both runs use the same imported corpus, the same caller (one `rh_` credential in a 0600 file), the same set and the
same Service. The first runs while RelayBrain still serves notes from the Fabric; the second after the switch to
native notes with the vector driver.

```
python3 scripts/search_quality_gate.py run --side fabric --set questions.jsonl --set-sha256 <sha256> \
  --ref-map ref-map.json --api https://core.example/api --token-file caller.token --source <Service id> \
  --out fabric-run.json
python3 scripts/search_quality_gate.py run --side native ... --out native-run.json
python3 scripts/search_quality_gate.py compare --fabric fabric-run.json --native native-run.json \
  --dial-ms <the core's search dial> --out verdict.json --report report.md
```

Per side: recall@10, MRR@10, meaning-only recall@10, p50/p95 search latency (client wall time). The verdict is:

- **PASS** when native recall@10 >= Fabric recall@10, native MRR@10 >= Fabric MRR@10 - 0.02 and native p95 <= the
  search dial (exact fractions; the boundaries pass);
- **FAIL** when any of the three does not hold (exit status 1): no switch; tune on DEV and run again, with the
  numbers of every run in the Report;
- **NOT BINDING** (exit status 4) when the measurement is not the one the gate names: the runs differ in set, Service,
  caller, ref map or rules; the rules or the set depart from the design defaults; any question was not answered,
  answered partially (keyword fallback), errored, names an unmapped or ambiguous note, or has a false meaning-only
  claim. Fix the cause and run both sides again.

`report.md` is the Report body: a summary line of at most 500 characters, the metric table, the checks, the reasons
a verdict is not binding, and the ids (never the text) of the questions whose ranks differ.
