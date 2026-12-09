"""Runtime parity and latency evidence for an embedding runtime (default store N3; design section 6.2 (c)).

The design's condition (c) for EmbeddingGemma 2: "the runtime's vectors against reference sentence-transformers vectors
(bf16/fp32, never fp16) on the frozen eval set, plus a CPU latency figure". This module computes that evidence; it does not
choose a model (embedding_models.select_default does, from the report this module writes) and it holds no runtime.

- The runtime is reached ONLY through `embedder.Embedder`, which only `Embedder.for_registered` builds (drill F11: no call
  without a registered provider). `measure` refuses anything else before it reads a vector.
- The eval set is a JSON-lines file of {"id", "kind": "query"|"document", "text"[, "title"]}; it is frozen by its sha256,
  which the reference names and the report records. The default store's public eval set is N10's; any frozen set can be
  measured, and the report names the one it was.
- The reference is a JSON-lines file: a header {"reference_schema": 1, "dtype": "fp32"|"bf16", "library",
  "library_version", "model_id", "model_revision", "eval_set_sha256", "input_template_version", "dimensions"}, then one
  {"id", "vector"} per eval item, computed over EXACTLY the strings the adapter sends (`rendered_inputs`: the profile's
  task-prefix templates applied), so the two sides embed the same text. A reference in fp16, or of another eval set,
  template or dimension, is refused (`ReferenceInvalid`).
- Parity: per item, the cosine of the runtime's vector and the reference's; for each query, the agreement of the top-k
  documents ranked by the reference and by the runtime. Latency: query embeds through the adapter at concurrency 1, 2, 4
  and 10 (the load levels of the Fabric's g3 measurement), after one warm-up call; p50, p95 and max in milliseconds.
- The report is bound to the configuration's fingerprint and carries a digest over its own content; `verify_report`
  recomputes the digest AND the verdict from the figures and refuses thresholds below FLOOR, so an edited verdict, a
  lowered threshold or a missing CPU figure does not pass. The digest detects an edit; it does not authenticate the
  operator (the report is the operator's evidence, kept beside the pin). A passing report also rests on enough evidence:
  top-k at k >= MIN_TOP_K over more documents than k, at least MIN_QUERIES queries and MIN_DOCUMENTS documents, and a
  latency figure at every level of LEVELS.
"""
import hashlib
import json
import math
import operator
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from .embedder import INPUT_CHARS_MAX, Embedder, EmbedderError, InputTemplates
from .embedding_models import PROFILES

REPORT_SCHEMA = 1
REFERENCE_SCHEMA = 1
HARNESS = 'relaybrain-embedder-parity/1'
REFERENCE_DTYPES = ('fp32', 'bf16')
HARDWARE = ('cpu', 'gpu')
LEVELS = (1, 2, 4, 10)
EVAL_BYTES_MAX = 64 * 1024 * 1024
EVAL_ITEMS_MAX = 100000
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}')
TITLE_CHARS_MAX = 512
# The lowest thresholds a passing report may use. Not a design figure: the design names the check, not its numbers, so
# these are this harness's floor, recorded in every report (docs/embedder-adapter.md, "Runtime parity").
FLOOR = {'min_cosine': 0.99, 'mean_cosine': 0.995, 'topk_agreement': 0.9}
# The smallest evidence a passing report may rest on, also this harness's floor (not design figures): the top-k agreement is
# measured at k >= 10 over strictly more documents than k (with k documents or fewer every ranking agrees, a reversed one
# included), on an eval set of at least 100 queries and 1,000 documents, at every load level of LEVELS.
MIN_TOP_K = 10
MAX_TOP_K = 100
MIN_QUERIES = 100
MIN_DOCUMENTS = 1000
DEFAULT_TOP_K = MIN_TOP_K
REPORT_KEYS = frozenset({'report_schema', 'harness', 'profile', 'config_fingerprint', 'input_template_version', 'dimensions',
                         'eval_set', 'reference', 'thresholds', 'parity', 'latency', 'passed', 'report_digest'})


class ParityError(ValueError):
    """The evidence cannot be computed as asked (nothing is reported)."""


class EvalSetInvalid(ParityError):
    pass


class ReferenceInvalid(ParityError):
    pass


class NotARegisteredEmbedder(ParityError):
    """Drill F11: only an adapter built from a registered provider configuration is measured."""


@dataclass(frozen=True)
class EvalItem:
    id: str
    kind: str
    text: str
    title: str | None


@dataclass(frozen=True)
class EvalSet:
    items: tuple
    sha256: str

    @property
    def queries(self) -> tuple:
        return tuple(i for i in self.items if i.kind == 'query')

    @property
    def documents(self) -> tuple:
        return tuple(i for i in self.items if i.kind == 'document')


@dataclass(frozen=True)
class Reference:
    header: dict
    vectors: dict
    sha256: str


@dataclass(frozen=True)
class Thresholds:
    min_cosine: float = FLOOR['min_cosine']
    mean_cosine: float = FLOOR['mean_cosine']
    topk_agreement: float = FLOOR['topk_agreement']
    top_k: int = DEFAULT_TOP_K

    def __post_init__(self):
        for name, floor in FLOOR.items():
            value = getattr(self, name)
            if type(value) is not float or not floor <= value <= 1.0:
                raise ParityError(name + ': a float between the floor and 1')
        if type(self.top_k) is not int or not MIN_TOP_K <= self.top_k <= 100:
            raise ParityError('top_k: %d..100' % MIN_TOP_K)

    def as_dict(self) -> dict:
        return {'min_cosine': self.min_cosine, 'mean_cosine': self.mean_cosine, 'topk_agreement': self.topk_agreement,
                'top_k': self.top_k}


def _lines(raw: bytes, what, error) -> list:
    if len(raw) > EVAL_BYTES_MAX:
        raise error(what + ': too large')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise error(what + ': not UTF-8') from None
    out = []
    for number, line in enumerate(text.split('\n'), 1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            raise error('%s: line %d is not JSON' % (what, number)) from None
    return out


def parse_eval_set(raw: bytes) -> EvalSet:
    items, seen, seen_texts = [], set(), {'query': set(), 'document': set()}
    for row in _lines(raw, 'eval set', EvalSetInvalid):
        if type(row) is not dict or not {'id', 'kind', 'text'} <= set(row) <= {'id', 'kind', 'text', 'title'}:
            raise EvalSetInvalid('eval item: id, kind, text[, title]')
        ident, kind, text, title = row['id'], row['kind'], row['text'], row.get('title')
        if type(ident) is not str or ID.fullmatch(ident) is None or ident in seen:
            raise EvalSetInvalid('eval item id: an identifier, unique')
        if kind not in ('query', 'document'):
            raise EvalSetInvalid('eval item kind: query or document')
        if type(text) is not str or not 1 <= len(text) <= INPUT_CHARS_MAX:
            raise EvalSetInvalid('eval item text shape')
        if title is not None and (kind != 'document' or type(title) is not str or not 1 <= len(title) <= TITLE_CHARS_MAX):
            raise EvalSetInvalid('eval item title: documents only, a short string')
        if text in seen_texts[kind]:
            raise EvalSetInvalid('eval item text: unique within ' + kind)
        seen.add(ident)
        seen_texts[kind].add(text)
        items.append(EvalItem(ident, kind, text, title))
    if len(items) > EVAL_ITEMS_MAX:
        raise EvalSetInvalid('eval set: too many items')
    result = EvalSet(tuple(items), hashlib.sha256(raw).hexdigest())
    if not result.queries or not result.documents:
        raise EvalSetInvalid('eval set: at least one query and one document')
    return result


def rendered_inputs(eval_set: EvalSet, templates: InputTemplates) -> list:
    """[(id, kind, the exact string the adapter sends)]: what a reference must embed, with no prompt of its own."""
    out = []
    for item in eval_set.items:
        if item.kind == 'query':
            out.append((item.id, item.kind, templates.render_query(item.text)))
        else:
            out.append((item.id, item.kind, templates.render_document(item.text, item.title)))
    return out


REFERENCE_HEADER = frozenset({'reference_schema', 'dtype', 'library', 'library_version', 'model_id', 'model_revision',
                              'eval_set_sha256', 'input_template_version', 'dimensions'})


def _identifier(value, what):
    if type(value) is not str or ID.fullmatch(value) is None:
        raise ReferenceInvalid(what + ' shape')
    return value


def parse_reference(raw: bytes, eval_set: EvalSet) -> Reference:
    rows = _lines(raw, 'reference', ReferenceInvalid)
    if not rows or type(rows[0]) is not dict or set(rows[0]) != REFERENCE_HEADER:
        raise ReferenceInvalid('reference header: missing or unknown field')
    header = rows[0]
    if type(header['reference_schema']) is not int or header['reference_schema'] != REFERENCE_SCHEMA:
        raise ReferenceInvalid('reference_schema')
    if header['dtype'] not in REFERENCE_DTYPES:
        raise ReferenceInvalid('reference dtype: fp32 or bf16 (never fp16)')
    for key in ('library', 'library_version', 'model_id', 'model_revision', 'input_template_version'):
        _identifier(header[key], key)
    if header['eval_set_sha256'] != eval_set.sha256:
        raise ReferenceInvalid('reference: of another eval set')
    dims = header['dimensions']
    if type(dims) is not int or not 1 <= dims <= 65536:
        raise ReferenceInvalid('reference dimensions')
    vectors = {}
    for row in rows[1:]:
        if type(row) is not dict or set(row) != {'id', 'vector'} or type(row['id']) is not str or row['id'] in vectors:
            raise ReferenceInvalid('reference row: id, vector; one per item')
        values = row['vector']
        if type(values) is not list or len(values) != dims or \
                any(type(x) not in (int, float) or not math.isfinite(x) for x in values):
            raise ReferenceInvalid('reference vector shape')
        if not any(values):
            raise ReferenceInvalid('reference vector: zero')    # refused here, before any runtime call
        vectors[row['id']] = tuple(float(x) for x in values)
    if set(vectors) != {i.id for i in eval_set.items}:
        raise ReferenceInvalid('reference: not exactly the eval set\'s items')
    return Reference(dict(header), vectors, hashlib.sha256(raw).hexdigest())


def _unit(values) -> tuple:
    norm = math.sqrt(sum(x * x for x in values))
    if not norm > 0.0 or not math.isfinite(norm):
        raise ParityError('a zero vector')
    return tuple(x / norm for x in values)


def _dot(a, b) -> float:
    return sum(map(operator.mul, a, b))


def _percentile(values: list, fraction: float) -> float:
    ordered = sorted(values)
    rank = max(1, math.ceil(fraction * len(ordered)))      # nearest rank
    return ordered[rank - 1]


def _top(query, documents: dict, k: int) -> set:
    ranked = sorted(documents, key=lambda ident: (-_dot(query, documents[ident]), ident))
    return set(ranked[:k])


def parity(runtime: dict, reference: dict, eval_set: EvalSet, top_k: int) -> dict:
    """The parity figures of two {id: vector} maps over one eval set (both are unit-normalised here)."""
    run = {k: _unit(v) for k, v in runtime.items()}
    ref = {k: _unit(v) for k, v in reference.items()}
    cosines = {i.id: _dot(run[i.id], ref[i.id]) for i in eval_set.items}
    docs = [i.id for i in eval_set.documents]
    k = min(top_k, len(docs))
    run_docs = {d: run[d] for d in docs}
    ref_docs = {d: ref[d] for d in docs}
    agreements = [len(_top(ref[q.id], ref_docs, k) & _top(run[q.id], run_docs, k)) / k for q in eval_set.queries]
    values = list(cosines.values())
    worst = sorted(cosines, key=lambda ident: (cosines[ident], ident))[:5]
    return {'items': len(values), 'min_cosine': round(min(values), 6), 'mean_cosine': round(sum(values) / len(values), 6),
            'p5_cosine': round(_percentile(values, 0.05), 6), 'topk_agreement': round(sum(agreements) / len(agreements), 6),
            'top_k': k, 'worst': worst}


def measure_latency(embedder: Embedder, texts: list, *, levels=LEVELS, requests: int = 40, clock=time.perf_counter) -> list:
    """Query-embed latency through the adapter at each concurrency level (one warm-up call first)."""
    if not texts or type(requests) is not int or requests < 1:
        raise ParityError('latency: texts and a request count')
    if not levels or any(type(level) is not int or not 1 <= level <= 64 for level in levels):
        raise ParityError('latency level: 1..64')
    embedder.embed_query(texts[0])
    out = []
    for level in levels:
        count = max(requests, level)

        def one(i):
            start = clock()
            try:
                embedder.embed_query(texts[i % len(texts)])
            except EmbedderError:
                return None
            return (clock() - start) * 1000.0
        with ThreadPoolExecutor(max_workers=level) as pool:
            results = list(pool.map(one, range(count)))
        times = [r for r in results if r is not None]
        entry = {'concurrency': level, 'requests': count, 'errors': count - len(times)}
        if times:
            entry.update({'p50_ms': round(_percentile(times, 0.5), 1), 'p95_ms': round(_percentile(times, 0.95), 1),
                          'max_ms': round(max(times), 1)})
        out.append(entry)
    return out


def _canonical(report: dict) -> bytes:
    body = {k: v for k, v in report.items() if k != 'report_digest'}
    return json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')


def _verdict(thresholds: dict, figures: dict) -> bool:
    return (figures['min_cosine'] >= thresholds['min_cosine']
            and figures['mean_cosine'] >= thresholds['mean_cosine']
            and figures['topk_agreement'] >= thresholds['topk_agreement'])


def measure(embedder: object, profile: str, eval_set: EvalSet, reference: Reference, *, hardware: str,
            thresholds: Thresholds = Thresholds(), levels=LEVELS, requests: int = 40, clock=time.perf_counter) -> dict:
    """Embed the eval set through the registered adapter, compare with the reference, measure latency; return the report."""
    if type(embedder) is not Embedder:
        raise NotARegisteredEmbedder('an Embedder built by Embedder.for_registered is required')
    model = PROFILES.get(profile)
    if model is None:
        raise ParityError('unknown profile')
    if embedder.templates.version != model.templates.version or embedder.dimensions != model.dimensions:
        raise ParityError('the registered configuration is not of this profile')
    header = reference.header
    if header['input_template_version'] != embedder.templates.version:
        raise ReferenceInvalid('reference: rendered with another template')
    if header['dimensions'] != embedder.dimensions:
        raise ReferenceInvalid('reference: another dimension')
    if header['eval_set_sha256'] != eval_set.sha256:
        raise ReferenceInvalid('reference: of another eval set')
    if hardware not in HARDWARE:
        raise ParityError('hardware: cpu or gpu')
    if type(thresholds) is not Thresholds:
        raise ParityError('thresholds shape')
    documents = eval_set.documents
    runtime = dict(zip([d.id for d in documents],
                       embedder.embed_documents([d.text for d in documents], [d.title for d in documents])))
    for query in eval_set.queries:
        runtime[query.id] = embedder.embed_query(query.text)
    figures = parity(runtime, reference.vectors, eval_set, thresholds.top_k)
    latency = measure_latency(embedder, [q.text for q in eval_set.queries], levels=levels, requests=requests, clock=clock)
    report = {
        'report_schema': REPORT_SCHEMA, 'harness': HARNESS, 'profile': profile, 'config_fingerprint': embedder.fingerprint,
        'input_template_version': embedder.templates.version, 'dimensions': embedder.dimensions,
        'eval_set': {'sha256': eval_set.sha256, 'queries': len(eval_set.queries), 'documents': len(documents)},
        'reference': {'sha256': reference.sha256, 'dtype': header['dtype'], 'library': header['library'],
                      'library_version': header['library_version'], 'model_id': header['model_id'],
                      'model_revision': header['model_revision']},
        'thresholds': thresholds.as_dict(), 'parity': figures, 'latency': {'hardware': hardware, 'levels': latency},
    }
    report['passed'] = _verdict(report['thresholds'], figures)
    report['report_digest'] = hashlib.sha256(_canonical(report)).hexdigest()
    return report


def _number(value) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def verify_report(report: object) -> list:
    """The problems that keep a report from counting as a passing parity check; [] when it passes.

    Recomputed, not trusted: the digest over the content, the verdict from the figures and the thresholds, the floor."""
    if type(report) is not dict or set(report) != REPORT_KEYS:
        return ['shape']
    try:
        if report['report_schema'] != REPORT_SCHEMA or report['harness'] != HARNESS:
            return ['schema']
        if hashlib.sha256(_canonical(report)).hexdigest() != report['report_digest']:
            return ['digest']
        problems = []
        thresholds, figures = report['thresholds'], report['parity']
        if any(not _number(thresholds[name]) or thresholds[name] < floor for name, floor in FLOOR.items()):
            problems.append('threshold-below-floor')
        if report['reference']['dtype'] not in REFERENCE_DTYPES:
            problems.append('reference-dtype')
        top_k, queries, documents = thresholds['top_k'], report['eval_set']['queries'], report['eval_set']['documents']
        if any(type(v) is not int for v in (top_k, queries, documents, figures['top_k'], figures['items'])):
            return problems + ['figures']
        if top_k < MIN_TOP_K:
            problems.append('top-k-below-floor')
        if documents <= top_k:
            problems.append('documents-not-above-top-k')
        elif top_k > MAX_TOP_K:
            problems.append('top-k-above-ceiling')
        if figures['top_k'] != top_k or figures['items'] != queries + documents:
            problems.append('figures-not-of-eval-set')
        if queries < MIN_QUERIES:
            problems.append('queries-below-floor')
        if documents < MIN_DOCUMENTS:
            problems.append('documents-below-floor')
        if not all(_number(figures[k]) for k in ('min_cosine', 'mean_cosine', 'topk_agreement')) or figures['items'] < 1:
            return problems + ['figures']
        verdict = _verdict(thresholds, figures)
        if report['passed'] is not verdict:
            problems.append('verdict-inconsistent')
        if not verdict:
            problems.append('parity-failed')
        latency = report['latency']
        levels = latency['levels'] if type(latency) is dict else None
        if latency.get('hardware') != 'cpu' or not levels or \
                any(entry.get('errors') != 0 or not _number(entry.get('p95_ms')) for entry in levels):
            problems.append('no-cpu-latency')
        elif not set(LEVELS) <= {entry.get('concurrency') for entry in levels}:
            problems.append('latency-levels-missing')
        return problems
    except (KeyError, TypeError, AttributeError, ValueError):
        return ['shape']
