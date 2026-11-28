"""Deterministic query reading rules R1-R12 (search ratings slice S2).

Reads a search query with fixed rules and returns `reading: {kinds, rules, hint?}`.
Every rule is a pure function of the query text, the server's current date, and
the admitted (released) hits only, so hidden notes never change `reading` or `hint`.
"""
from __future__ import annotations

import datetime
import re
from typing import Iterable, List, Optional, Sequence, Tuple

from .bm25 import tokenize

QUERY_RULE_MODES = ("off", "label", "on")
METADATA_ORDER_MODES = ("off", "on")
RERANKER_MODES = ("off", "shadow", "on")

CODE_SOURCE_HINT = "This looks like code. Search a code source."
ARCHIVE_DATE_HINT = "Older material may be in the archive: include archive"

RULE_KINDS = {
    "R1": "e-number",
    "R2": "card-or-sha",
    "R3": "code identifier",
    "R4": "date",
    "R5": "latest",
    "R6": "note-type",
    "R7": "exact-title",
    "R8": "how-to",
    "R9": "polish",
    "R10": "project",
    "R11": "personal",
    "R12": "concept",
}

# R1: E + 1-4 digits + optional letter, standalone
_R1_RE = re.compile(r"(?<![\w.\-])[Ee]\d{1,4}[a-zA-Z]?(?![\w.\-])")

# R2: UUID or 7-40 hex chars with at least one digit and one hex letter
_UUID_RE = re.compile(
    r"(?<![\w.\-])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![\w.\-])"
)
_HEX_RE = re.compile(r"(?<![\w.\-])[0-9a-fA-F]{7,40}(?![\w.\-])")

# R3: snake_case, ALL_CAPS_WITH_UNDERSCORES, camelCase, dotted names, file names (.py, .ts, ...)
_SNAKE_RE = re.compile(r"(?<![\w.\-])[A-Za-z_][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+(?![\w.\-])")
_CAMEL_RE = re.compile(
    r"(?<![\w.\-])(?:[a-z]+[0-9]*[A-Z][A-Za-z0-9]*|[A-Z][a-z0-9]+[A-Z][A-Za-z0-9]*)(?![\w.\-])"
)
_DOTTED_RE = re.compile(r"(?<![\w.\-])[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)+(?![\w.\-])")
_PROJECT_PROPER_NAMES = frozenset({"relayhall", "relaybrain", "pgvector", "fastmcp"})

# R4: ISO dates, compact dates, English & Polish month dates, yesterday / wczoraj
_ISO_DATE_RE = re.compile(r"\b(20\d{2})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\b")
_COMPACT_DATE_RE = re.compile(r"\b(20\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\b")
_EN_MONTHS = {
    "january": 1, "jan": 1,
    "february": 2, "feb": 2,
    "march": 3, "mar": 3,
    "april": 4, "apr": 4,
    "may": 5,
    "june": 6, "jun": 6,
    "july": 7, "jul": 7,
    "august": 8, "aug": 8,
    "september": 9, "sep": 9, "sept": 9,
    "october": 10, "oct": 10,
    "november": 11, "nov": 11,
    "december": 12, "dec": 12,
}
_PL_MONTHS = {
    "stycznia": 1, "styczeń": 1, "styczen": 1, "styczniu": 1,
    "lutego": 2, "luty": 2, "lutym": 2,
    "marca": 3, "marzec": 3, "marcu": 3,
    "kwietnia": 4, "kwiecień": 4, "kwiecien": 4, "kwietniu": 4,
    "maja": 5, "maj": 5, "maju": 5,
    "czerwca": 6, "czerwiec": 6, "czerwcu": 6,
    "lipca": 7, "lipiec": 7, "lipcu": 7,
    "sierpnia": 8, "sierpień": 8, "sierpien": 8, "sierpniu": 8,
    "września": 9, "wrzesnia": 9, "wrzesień": 9, "wrzesien": 9, "wrześniu": 9, "wrzesniu": 9,
    "października": 10, "pazdziernika": 10, "październik": 10, "pazdziernik": 10, "październiku": 10, "pazdzierniku": 10,
    "listopada": 11, "listopad": 11, "listopadzie": 11,
    "grudnia": 12, "grudzień": 12, "grudzien": 12, "grudniu": 12,
}
_EN_MONTH_PATTERN = "|".join(sorted(_EN_MONTHS, key=len, reverse=True))
_PL_MONTH_PATTERN = "|".join(sorted(_PL_MONTHS, key=len, reverse=True))
_PL_UNAMBIGUOUS_MONTH_PATTERN = "|".join(
    sorted((m for m in _PL_MONTHS if m != "maj"), key=len, reverse=True)
)
_EN_DMY_RE = re.compile(rf"\b([0-3]?\d)\s+({_EN_MONTH_PATTERN})\b(?:\s*,?\s*(20\d{{2}}))?", re.I)
_EN_MDY_RE = re.compile(rf"\b({_EN_MONTH_PATTERN})\s+([0-3]?\d)\b(?:\s*,?\s*(20\d{{2}}))?", re.I)
_PL_DMY_RE = re.compile(rf"\b([0-3]?\d)\s+({_PL_MONTH_PATTERN})\b(?:\s*,?\s*(20\d{{2}}))?", re.I)
_PL_MY_RE = re.compile(rf"\b({_PL_MONTH_PATTERN})\s+(20\d{{2}})\b", re.I)
_PL_MONTH_ALONE_RE = re.compile(rf"\b({_PL_UNAMBIGUOUS_MONTH_PATTERN})\b", re.I)
_RELATIVE_DATE_RE = re.compile(r"\b(yesterday|wczoraj)\b", re.I)

# R5: Latest
_R5_RE = re.compile(
    r"\b(?:latest|newest|most\s+recent|last|current|"
    r"najnowsz(?:y|a|e|ego|ej|ym|ych|ymi)|"
    r"ostatni(?:a|e|ego|ej|m|ch|mi)?|"
    r"aktualn(?:y|a|e|ego|ej|ym|ych|ymi))\b",
    re.I,
)

# R6: Type word
_R6_RE = re.compile(
    r"\b(?:handovers?|przekazani[aeu]|releases?|released|wydani[aeu]|"
    r"rulings?|decisions?|decyzj[aeiąę]|charters?|kart[ayę]|"
    r"reports?|raport(?:y|u|ów|ow)?|designs?|projekt(?:y|u|ów|ow)?|"
    r"runbooks?|wrap-?ups?)\b",
    re.I,
)

# R7: Quoted query
_QUOTED_RE = re.compile(r'"[^"\n]{2,}"|[\x27][^\x27\n]{2,}[\x27]|„[^”\n]{2,}”|“[^”\n]{2,}”')

# R8: How-to
_R8_RE = re.compile(
    r"\b(?:how\s+to|how\s+do\s+(?:i|we|you)|how\s+can\s+(?:i|we|you)|jak|instrukcj[aeięąo])\b",
    re.I,
)

# R9: Polish letters or common Polish words
_PL_CHARS_RE = re.compile(r"[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]")
_PL_WORDS = frozenset("""
jak gdzie kiedy dlaczego ktory ktora ktore czy jest sa byc bylo byla nie tak
oraz lub ani ale przez przy dla jako juz tez wiec tylko jeszcze wczoraj dzisiaj dzis
najnowszy najnowsza najnowsze najnowszego najnowszej ostatni ostatnia ostatnie ostatniego ostatniej
aktualny aktualna aktualne aktualnego aktualnej przekazanie przekazania wydanie wydania
decyzja decyzje decyzji karta karty raport raporty raportu projekt projekty projektu
instrukcja instrukcje instrukcji moj moje moja moich moim prywatne prywatny prywatna prywatnych
stycznia lutego marca kwietnia maja czerwca lipca sierpnia wrzesnia pazdziernika listopada grudnia
styczen luty marzec kwiecien czerwiec lipiec sierpien wrzesien pazdziernik listopad grudzien
przywrocic przywrócenie przywrocenie kopii bazy danych notatka notatki wyszukiwanie
""".split())
_WORD_SPLIT_RE = re.compile(r"[^\W_]+")

# R10: Project words
_R10_RE = re.compile(
    r"\b(?:relayhall|relaybrain|knowledge\s+fabric|kf|mcp|cards?|releases?|charters?)\b",
    re.I,
)

# R11: Mine / personal
_R11_RE = re.compile(
    r"\b(?:my|mine|personal|m[óo]j|moje|moja|moich|moim|prywatn[eyao]|prywatnych)\b",
    re.I,
)


def _fold_title(text: str) -> str:
    cleaned = (text or "").strip()
    if len(cleaned) >= 2 and cleaned[0] in '"\x27„“«' and cleaned[-1] in '"\x27”»':
        cleaned = cleaned[1:-1].strip()
    return " ".join(cleaned.split()).casefold()


def _safe_date(year: int, month: int, day: int) -> Optional[datetime.date]:
    try:
        return datetime.date(year, month, day)
    except ValueError:
        return None


def _extract_dates(query: str, today: datetime.date) -> Tuple[bool, List[datetime.date], List[str]]:
    matched = False
    dates: List[datetime.date] = []
    raw_spans: List[str] = []

    for m in _ISO_DATE_RE.finditer(query):
        matched = True
        raw_spans.append(m.group(0).casefold())
        d = _safe_date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if d is not None:
            dates.append(d)

    for m in _COMPACT_DATE_RE.finditer(query):
        matched = True
        raw_spans.append(m.group(0).casefold())
        d = _safe_date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if d is not None:
            dates.append(d)

    for m in _EN_DMY_RE.finditer(query):
        matched = True
        raw_spans.append(m.group(0).casefold())
        day = int(m.group(1))
        month = _EN_MONTHS[m.group(2).casefold()]
        year = int(m.group(3)) if m.group(3) else today.year
        d = _safe_date(year, month, day)
        if d is not None:
            dates.append(d)

    for m in _EN_MDY_RE.finditer(query):
        matched = True
        raw_spans.append(m.group(0).casefold())
        month = _EN_MONTHS[m.group(1).casefold()]
        day = int(m.group(2))
        year = int(m.group(3)) if m.group(3) else today.year
        d = _safe_date(year, month, day)
        if d is not None:
            dates.append(d)

    for m in _PL_DMY_RE.finditer(query):
        matched = True
        raw_spans.append(m.group(0).casefold())
        day = int(m.group(1))
        month = _PL_MONTHS[m.group(2).casefold()]
        year = int(m.group(3)) if m.group(3) else today.year
        d = _safe_date(year, month, day)
        if d is not None:
            dates.append(d)

    for m in _PL_MY_RE.finditer(query):
        matched = True
        raw_spans.append(m.group(0).casefold())
        month = _PL_MONTHS[m.group(1).casefold()]
        year = int(m.group(2))
        d = _safe_date(year, month, 1)
        if d is not None:
            dates.append(d)

    if _PL_MONTH_ALONE_RE.search(query):
        matched = True
        for m in _PL_MONTH_ALONE_RE.finditer(query):
            raw_spans.append(m.group(0).casefold())

    if _RELATIVE_DATE_RE.search(query):
        matched = True
        d = today - datetime.timedelta(days=1)
        dates.append(d)
        raw_spans.append(d.isoformat())

    return matched, dates, raw_spans


def analyze_query(
    query: str,
    released_notes: Sequence[Tuple[str, str, str]] = (),
    today: Optional[datetime.date] = None,
) -> dict:
    """Evaluate deterministic rules R1-R12 over `query` and `released_notes` ((path, title, body), ...)."""
    q = query or ""
    now_date = today or datetime.date.today()
    rules: List[str] = []
    hint: Optional[str] = None

    # R1: E-number
    r1_tokens = [m.group(0).casefold() for m in _R1_RE.finditer(q)]
    if r1_tokens:
        rules.append("R1")

    # R2: Card id, sha, uuid
    r2_tokens: List[str] = [m.group(0).casefold() for m in _UUID_RE.finditer(q)]
    q_without_uuids = _UUID_RE.sub(" ", q)
    for m in _HEX_RE.finditer(q_without_uuids):
        tok = m.group(0)
        if any(ch.isdigit() for ch in tok) and any(ch in "abcdefABCDEF" for ch in tok):
            r2_tokens.append(tok.casefold())
    if r2_tokens:
        rules.append("R2")

    # R3: Code name
    r3_tokens: List[str] = []
    for m in _SNAKE_RE.finditer(q):
        r3_tokens.append(m.group(0).casefold())
    for m in _CAMEL_RE.finditer(q):
        tok = m.group(0)
        if tok.casefold() not in _PROJECT_PROPER_NAMES:
            r3_tokens.append(tok.casefold())
    for m in _DOTTED_RE.finditer(q):
        r3_tokens.append(m.group(0).casefold())
    if r3_tokens:
        rules.append("R3")
        admitted_has_code = False
        for path, title, body in released_notes:
            combined = f"{path}\n{title}\n{body}".casefold()
            doc_tokens = set(tokenize(combined))
            if any(tok in combined or tok in doc_tokens for tok in r3_tokens):
                admitted_has_code = True
                break
        if not admitted_has_code:
            hint = CODE_SOURCE_HINT

    # R4: Date
    r4_matched, r4_dates, r4_spans = _extract_dates(q, now_date)
    if r4_matched:
        rules.append("R4")
        if hint is None:
            archive_cutoff = now_date - datetime.timedelta(days=14)
            before_archive = any(d <= archive_cutoff for d in r4_dates)
            date_markers = {d.isoformat() for d in r4_dates} | {d.strftime("%Y%m%d") for d in r4_dates} | set(r4_spans)
            admitted_has_date = any(
                any(marker in f"{path}\n{title}\n{body}".casefold() for marker in date_markers)
                for path, title, body in released_notes
            ) if date_markers else False
            if before_archive or len(released_notes) < 3 or not admitted_has_date:
                hint = ARCHIVE_DATE_HINT

    # R5: Latest
    if _R5_RE.search(q):
        rules.append("R5")

    # R6: Type word
    if _R6_RE.search(q):
        rules.append("R6")

    # R7: Exact title
    folded_q = _fold_title(q)
    quoted = bool(_QUOTED_RE.search(q.strip()))
    title_match = bool(
        folded_q and any(_fold_title(title) == folded_q for _path, title, _body in released_notes)
    )
    if quoted or title_match:
        rules.append("R7")

    # R8: How-to
    if _R8_RE.search(q):
        rules.append("R8")

    # R9: Polish
    words_lower = {w.casefold() for w in _WORD_SPLIT_RE.findall(q)}
    if _PL_CHARS_RE.search(q) or (words_lower & _PL_WORDS):
        rules.append("R9")

    # R10 & R11: Project words (unless cancelled by R11 Mine)
    has_r10 = bool(_R10_RE.search(q))
    has_r11 = bool(_R11_RE.search(q))
    if has_r10 and not has_r11:
        rules.append("R10")
    if has_r11:
        rules.append("R11")

    # R12: Concept (none of the above)
    if not rules:
        rules.append("R12")

    kinds = [RULE_KINDS[r] for r in rules]
    reading = {"kinds": kinds, "rules": rules}
    if hint is not None:
        reading["hint"] = hint
    return {
        "reading": reading,
        "r1_tokens": tuple(r1_tokens),
        "r2_tokens": tuple(r2_tokens),
        "r3_tokens": tuple(r3_tokens),
        "folded_title": folded_q,
    }


def read_query(
    query: str,
    released_notes: Sequence[Tuple[str, str, str]] = (),
    today: Optional[datetime.date] = None,
) -> dict:
    """Return the wire `reading` object `{kinds, rules, hint?}` for `query`."""
    return analyze_query(query, released_notes, today=today)["reading"]
