"""Client-side BM25 for the Knowledge Fabric's Qdrant keyword leg (card 21e6180d, ruling R3).

Qdrant 1.12.4 has sparse vectors and the IDF modifier (`"modifier": "idf"`, v1.10) but no
server-side BM25 inference (v1.15.2) and no Polish stemmer, so the keyword leg is computed
HERE, with the standard library only, and shipped to Qdrant as a named sparse vector:

  * document value per term = tf * (k1 + 1) / (tf + k1 * (1 - b + b * dl / avgdl)),
    k1 = 1.2, b = 0.75; dl = the number of terms this tokenizer emits for the chunk, avgdl
    the mean of that number over the generation (recorded with the generation);
  * query value = 1.0 per unique term; Qdrant multiplies in IDF from its own N and n
    (per collection), so query . document is BM25.

Tokenizer (TOKENIZER_VERSION; any change to it is a new version, and a new version means
the sparse vectors of a generation must be recomputed - copy-forward does that from text):

  1. NFKC, then casefold;
  2. Unicode word tokens ([^\\W_]+: letters and digits, split on everything else, '_' too);
  3. an identifier pass: a run of word characters joined by '.', '-' or '_' that contains a
     digit, '_' or '.' is ALSO emitted whole ("1.0.0-beta.28", "kf_sources", a uuid), so a
     whole code matches exactly while its parts (a uuid's 8-hex head) still match;
  4. both the diacritic form and the ASCII-folded form of every token ("żółw" and "zolw");
  5. no stemming in v1; a minimal English + Polish stopword list; tokens shorter than 2
     characters are dropped.

Term index = the first 4 bytes of blake2b(term, utf-8) read big-endian as an unsigned 32-bit
integer (the same collision class as fastembed's mmh3 indices). Colliding terms share an
index: their document values are summed and a query sends the index once.
"""
from __future__ import annotations

import hashlib
import re
import unicodedata
from collections import Counter
from typing import Dict, Iterable, List

TOKENIZER_VERSION = "kf-bm25-v1"
K1 = 1.2
B = 0.75
MIN_TOKEN_CHARS = 2

# Minimal on purpose: function words only (both diacritic and folded Polish forms).
STOPWORDS = frozenset("""
the an and or but of to for in on at by with from as is are was were be been being it its
this that these those not no do does did has have had will would can could should may might
than then so if into about over under out up we you they he she them his her our your their
oraz lub ani ale czy jak jest sa są byc być bylo było byla była nie tak to ten ta te tego tej
tym tych sie się ze że za na do od po przez przy dla jako juz już tez też wiec więc ktory który
ktora która ktore które jego jej ich mi mnie nam was go co gdy aby bo lecz tylko jeszcze
""".split())

_WORD_RE = re.compile(r"[^\W_]+")
_RUN_RE = re.compile(r"[^\W_]+(?:[._\-]+[^\W_]+)+")
_CODE_MARK_RE = re.compile(r"[\d._]")
# letters that NFKD does not decompose into base + combining mark
_FOLD_EXTRA = str.maketrans({"ł": "l", "đ": "d", "ø": "o", "ħ": "h", "ı": "i", "ŧ": "t",
                             "æ": "ae", "œ": "oe", "þ": "th", "ð": "d"})


def fold(token: str) -> str:
    """ASCII-ish folding of an already casefolded token: strip combining marks, then map the
    letters NFKD leaves whole (Polish 'ł' among them)."""
    decomposed = unicodedata.normalize("NFKD", token)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return stripped.translate(_FOLD_EXTRA)


def _normalise(text: str) -> str:
    return unicodedata.normalize("NFKC", text or "").casefold()


def _forms(token: str) -> List[str]:
    folded = fold(token)
    return [token] if folded == token else [token, folded]


def tokenize(text: str) -> List[str]:
    """Every term occurrence of `text`, in order (words first, then whole identifiers)."""
    norm = _normalise(text)
    out: List[str] = []
    for word in _WORD_RE.findall(norm):
        if len(word) < MIN_TOKEN_CHARS or word in STOPWORDS:
            continue
        for form in _forms(word):
            if form not in STOPWORDS:
                out.append(form)
    for run in _RUN_RE.findall(norm):
        if _CODE_MARK_RE.search(run):
            out.extend(_forms(run))
    return out


def term_index(term: str) -> int:
    return int.from_bytes(hashlib.blake2b(term.encode("utf-8")).digest()[:4], "big")


def doc_length(text: str) -> int:
    return len(tokenize(text))


def _sparse(weights: Dict[int, float]) -> Dict[str, list]:
    idx = sorted(weights)
    return {"indices": idx, "values": [weights[i] for i in idx]}


def doc_vector(text: str, avgdl: float, k1: float = K1, b: float = B) -> Dict[str, list]:
    """The BM25 document side of one chunk as a Qdrant sparse vector {indices, values}
    (empty lists when the chunk has no terms)."""
    terms = tokenize(text)
    if not terms:
        return {"indices": [], "values": []}
    dl = len(terms)
    norm = (1.0 - b + b * dl / avgdl) if avgdl and avgdl > 0 else 1.0
    weights: Dict[int, float] = {}
    for term, tf in Counter(terms).items():
        value = tf * (k1 + 1.0) / (tf + k1 * norm)
        i = term_index(term)
        weights[i] = weights.get(i, 0.0) + value
    return _sparse(weights)


def query_vector(text: str) -> Dict[str, list]:
    """The BM25 query side: 1.0 per unique term (Qdrant applies IDF)."""
    return _sparse({term_index(t): 1.0 for t in set(tokenize(text))})


def average_length(texts: Iterable[str]) -> float:
    n = total = 0
    for t in texts:
        n += 1
        total += doc_length(t)
    return (total / n) if n else 0.0


def word_match_share(query: str, title: str, text: str) -> float:
    """The share (0..1, 2 places) of `query`'s distinct tokenized terms present in `title` and `text`."""
    q_terms = set(tokenize(query))
    if not q_terms:
        return 0.0
    doc_terms = set(tokenize(f"{title or ''}\n{text or ''}"))
    return round(len(q_terms & doc_terms) / len(q_terms), 2)
