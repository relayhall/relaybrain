"""The secret pre-scan, copied byte for byte from governor.py for the digester image (design DD-3, section 5).

The digester image installs the relaybrain wheel without its runtime dependencies (its own lock, section 7.2), so it
cannot import governor.py (which needs PyJWT and the fabric driver). The block between the two markers below is the
governor's pre-scan block, byte for byte; tests/test_digest_prescan_copy.py fails when either copy drifts. Edit the
governor's block, then re-copy it here.
"""
import collections
import functools
import math
import re

# ---- BEGIN governor copy ----
# ---- the secret pre-scan (C.11 content_secret_suspect, amended by E140; U-11 measured) -----------------
# Refused before anything leaves RelayBrain, over the title and the content. The refusal is the code alone:
# no rule here keeps, logs, returns or raises with the suspect value (docs/governor.md, "Secret pre-scan").
_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]{1,64}-----")
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}")
# A credential STRING: the header or scheme followed by a token-shaped value of 16+ characters. The bare
# words (a note about KF credentials or bearer authentication) pass: measured on both repositories' docs
# (U-11), the bare header name alone refused 6 of 70 operational notes and caught no value.
_KF_CREDENTIAL = re.compile(r"x-kf-credential[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9._~+/=-]{16,}", re.I)
_BEARER = re.compile(r"Bearer +[A-Za-z0-9._~+/-]{16,}=*")
# E140: the RelayHall credential shape rh_<env>_<key id>.<secret>, whatever its entropy (a dev or fixture
# key can be low-entropy and still a credential).
_RH_CREDENTIAL = re.compile(r"rh_[a-z]{2,8}_[A-Za-z0-9]{6,64}\.[A-Za-z0-9_-]{20,}")
_AWS_KEY_RE = re.compile(r"(?<![0-9A-Z])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])")
_GITHUB_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}(?![A-Za-z0-9])")
# E140: a bare 64-hex value (the Knowledge Fabric credential shape, and a sha256 digest's): refused unless
# the block it stands in (its paragraph, list or table) marks digests, or it is a sha256sum line; a
# credential label right before it refuses it even there. The digest vocabulary is matched as WORDS (r5): a
# word start or a camelCase hump on the left (packetSha, contentHash, configDigest), the listed endings and
# then a word end or a camelCase hump on the right; a word that merely contains one (spin, hashtag,
# indigestion, a name ending in -sha, sealed) marks nothing.
_BARE_HEX64 = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{64}(?![0-9A-Za-z])")
_WORD_START = r"(?:(?<![A-Za-z])|(?<=[a-z])(?=[A-Z]))"
_WORD_END = r"(?:(?![A-Za-z])|(?=[A-Z][a-z]))"
_DIGEST_WORD = re.compile(_WORD_START + r"(?i:sha(?:-?(?:1|2|256|384|512))?(?:sums?)?|digests?|hash(?:es)?|checksums?"
                          r"|fingerprints?|manifests?|receipts?|seals?|pin(?:s|ned)?|sums)" + _WORD_END)
_SUM_LINE = re.compile(r"[0-9A-Fa-f]{64}(?: \*| {1,2})\S")
_BLANK_LINE = re.compile(r"\n[ \t\r]*\n")
_CREDENTIAL_LABEL = re.compile(r"(?i)(?:credential|cred|token|secret|passw(?:or)?d|(?:api|access|private|secret|session"
                               r"|signing)[-_ ]?key|bearer|authorization|kf_cred[a-z0-9_]*)s?[\"'`*]*\s{0,2}[:=]?"
                               r"\s{0,2}[\"'`*]*$")
# E140: bare high-entropy tokens. A candidate is a maximal run of token characters, 32 or more. UUIDs and
# hex runs of 32+ are cut out first (identifiers and digests, judged by the rule above or not at all).
# Each remaining piece of 32+ is a secret when any of these says "random" (r5; r6 judges runs inside it too):
# - against its own alphabet: its Shannon entropy per character, over its own character frequencies, is
#   above the entropy a uniformly random string of its length over its alphabet is expected to have minus
#   ENTROPY_MARGIN bits (or above BASE_RUN_BITS, the base's bar, when that is lower), AND it switches between
#   lower case, upper case and digits at MIXING_RATIO or more of the rate such a string is expected to switch
#   at. Its alphabet is the classes it uses (26 per letter case, 10 for digits) plus each other symbol it
#   carries. A piece of one class (letters of one case, or digits) has no expected switching, and this test
#   never refuses it;
# - the 50384da run rule, kept for runs that are not mixed-case: a base64 or base64url run of 40+ characters
#   above BASE_RUN_BITS bits per character. So no single-case token is refused less often than the base
#   refused it; mixed-case runs, the base's false positives (paths, CamelCase names), are left to the first
#   test;
# - r6: each such run that is not mixed-case, judged against its own alphabet by the first test; and the value
#   of each `name=value` in the piece (the text after an `=`), judged by the first test as it would be alone.
# Case is judged per RUN, never over the piece (r6): an env name, a key or a path joined to a token by `=` or
# `/` is not the token, so `SESSION_SECRET=<token>` or `Docs/Keys/<token>.txt` is refused whenever the token
# alone is. A mixed-case run inside a path is left to the first test over the whole piece (a declared limit).
# A value right after a digest label (sha256, sha-256, digest, checksum, hash, as words; or an SRI prefix
# such as sha256-) is a digest. How the numbers were chosen: docs/governor.md, "Secret pre-scan"
# (scripts/secret_prescan_calibration.py).
CANDIDATE_FLOOR = 32
ENTROPY_MARGIN = 0.4
MIXING_RATIO = 0.56
BASE_RUN_BITS = 4.5
_CANDIDATE = re.compile(r"[A-Za-z0-9_+/=.-]{%d,}" % CANDIDATE_FLOOR)
_BASE_RUNS = (re.compile(r"[A-Za-z0-9_-]{40,}"), re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"))
_IDENTIFIER = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
                         r"|(?<![0-9A-Za-z])[0-9A-Fa-f]{32,}(?![0-9A-Za-z])")
_DIGEST_LABEL = re.compile(_WORD_START + r"(?i:sha-?(?:1|256|384|512)|digest|checksum|hash)[\"'`*]*\s{0,2}[:=-]?\s{0,2}"
                           r"[\"'`*(]*$")
_SRI = re.compile(r"(?i)sha(?:1|256|384|512)[-:=]")


def _entropy(text):
    counts = collections.Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


@functools.lru_cache(maxsize=4096)
def random_entropy(n, k=64):
    """The expected Shannon entropy (bits per character, over its own character frequencies) of n
    characters drawn uniformly from k: exact, summed over each symbol's binomial count (terms past 12
    standard deviations are below float precision)."""
    p = 1.0 / k
    mean, sd = n * p, math.sqrt(n * p * (1 - p))
    total = 0.0
    for c in range(1, min(n, int(mean + 12 * sd) + 12) + 1):
        log_pmf = (math.lgamma(n + 1) - math.lgamma(c + 1) - math.lgamma(n - c + 1)
                   + c * math.log(p) + (n - c) * math.log1p(-p))
        total += math.exp(log_pmf) * c * math.log2(c / n)
    return -k * total / n


def _mixing(text):
    """The share of adjacent letter/digit pairs that switch between lower case, upper case and digits."""
    seq = ["l" if c.islower() else "u" if c.isupper() else "d" for c in text if c.isalnum()]
    return sum(a != b for a, b in zip(seq, seq[1:])) / max(1, len(seq) - 1)


def _alphabet(piece):
    """The alphabet a random string with `piece`'s character classes is drawn from: its size (26 per letter
    case present, 10 for digits, one per other symbol present) and the share of adjacent letter/digit pairs
    a uniform draw from it is expected to switch class at (1 minus the sum of the squared class shares)."""
    sizes = [n for n, present in ((26, str.islower), (26, str.isupper), (10, str.isdigit)) if any(map(present, piece))]
    total = sum(sizes)
    switching = 1 - sum((n / total) ** 2 for n in sizes) if total else 0.0
    return total + len({c for c in piece if not c.isalnum()}), switching


def entropy_bar(piece, size=None):
    """The entropy (bits per character) a piece must exceed to count as random against its own alphabet: the
    expected entropy of a uniform draw over that alphabet minus ENTROPY_MARGIN, never above BASE_RUN_BITS (an
    entropy the base called random stays random; only the case-mixing test can pass such a piece)."""
    bar = random_entropy(len(piece), max(2, size or _alphabet(piece)[0])) - ENTROPY_MARGIN
    return min(bar, BASE_RUN_BITS)


def _mixed_case(text):
    return any(map(str.islower, text)) and any(map(str.isupper, text))


def _alphabet_random(text):
    """The test against its own alphabet: entropy above `entropy_bar` AND case mixing at MIXING_RATIO or more
    of the rate a uniform draw over its classes switches at (one class alone: never random here)."""
    size, switching = _alphabet(text)
    return switching > 0 and _entropy(text) > entropy_bar(text, size) and _mixing(text) >= MIXING_RATIO * switching


def _base_runs(piece):
    return [m.group(0) for rx in _BASE_RUNS for m in rx.finditer(piece)]


def _single_case_base_run(piece):
    """The 50384da run rule, over each run that is not mixed-case itself (r6: the case of the run, not of the
    piece; a name or path joined to the token never excuses it)."""
    return any(not _mixed_case(run) and _entropy(run) > BASE_RUN_BITS for run in _base_runs(piece))


def _single_case_random_run(piece):
    """r6: each run that is not mixed-case itself, judged against its own alphabet, as it would be alone."""
    return any(not _mixed_case(run) and _alphabet_random(run) for run in _base_runs(piece))


def _assigned_value_random(piece):
    """r6: the value of each `name=value` in the piece (the text after an `=`), judged against its own alphabet
    as it would be alone: a name joined to a token by `=` never dilutes the token's case mixing."""
    return any(_alphabet_random(value) for value in piece.split("=")[1:] if len(value) >= CANDIDATE_FLOOR)


def _random_token(piece):
    if len(piece) < CANDIDATE_FLOOR:
        return False
    return (_alphabet_random(piece) or _single_case_base_run(piece) or _single_case_random_run(piece)
            or _assigned_value_random(piece))


def _bare_hex_credential(text):
    if not _BARE_HEX64.search(text):
        return False
    for block in _BLANK_LINE.split(text):
        marked = None
        for m in _BARE_HEX64.finditer(block):
            line = block.rfind("\n", 0, m.start()) + 1
            if _CREDENTIAL_LABEL.search(block, max(line, m.start() - 48), m.start()):
                return True
            if line == m.start() and _SUM_LINE.match(block, line):
                continue
            if marked is None:
                marked = bool(_DIGEST_WORD.search(block))
            if not marked:
                return True
    return False


def _high_entropy_token(text):
    for run in _CANDIDATE.finditer(text):
        line = text.rfind("\n", 0, run.start()) + 1
        start = run.start()
        for cut in [*_IDENTIFIER.finditer(text, run.start(), run.end()), None]:
            end = cut.start() if cut else run.end()
            piece = text[start:end]
            if (_random_token(piece) and not _SRI.match(piece)
                    and not _DIGEST_LABEL.search(text, max(line, start - 24), start)):
                return True
            start = cut.end() if cut else end
    return False


PRESCAN_RULES = (("pem", _PEM.search), ("jwt", _JWT.search), ("kf_credential", _KF_CREDENTIAL.search),
                 ("bearer", _BEARER.search), ("rh_credential", _RH_CREDENTIAL.search),
                 ("aws_access_key", _AWS_KEY_RE.search), ("github_token", _GITHUB_TOKEN_RE.search),
                 ("bare_hex64", _bare_hex_credential), ("high_entropy", _high_entropy_token))


def secret_rule(text):
    """The name of the first pre-scan rule `text` trips, or None. A name, never the value: the ledger keeps
    only the reason class (`content_secret_suspect`); the names serve scripts/secret_prescan_calibration.py."""
    for name, trips in PRESCAN_RULES:
        if trips(text):
            return name
    return None
# ---- END governor copy ----
