"""RB-11 Governor v0: note writes through RelayBrain (propose -> preview -> commit).

The RelayHall core (the door) vouches for who is asking with a WRITE assertion; RelayBrain checks that the
target is inside what that account may write and that the note's audience is no broader than the
INTERSECTION of its sources' audiences, on the RelayHall plane and on the Knowledge Fabric plane; the
Knowledge Fabric receives the write from ONE relay-class credential that only this module reads, renders
the note with `captured-by: relaybrain/<account>`, and RelayBrain reads it back and verifies the sha256.

Design: RB-11 Governor v0 (ratified 2026-10-11), sections C.1-C.11, C.15, C.16; declared change D-7.

  wire (C.2)    POST /knowledge/write/{propose,preview,commit}, behind the source channel and 64 KiB cap
  identity      a write assertion (typ rh-knowledge-write-assertion+jwt, op, optional tsk+prj), a
                write-side jti replay set (table write_jti, kept to exp+10 s)        (C.3)
  authority     Control.write_scope: account and W(account) from the lifecycle snapshot (C.4)
  target        default / personal / an opaque compartment id, or the named aliases shared and project
                (KF-CUT-T); one refusal code for every target outside W(account); revision_of updates only
                the caller's own note (C.5)
  audience      INTERSECTION over the implicit and declared basis, both planes, at propose, preview
                and commit (C.6); the preview carries the exact bytes and the resolved audience (C.7)
  basis (E854)  the implicit basis kind is decided once at propose and stored with the proposal (basis_kind):
                task context -> `task` (the task's project); no task context and a NAMED project target already
                in W(account) -> `project_write` (that project); kf:shared without task context -> `shared` (A1);
                otherwise -> `personal`. Preview and commit re-check the stored kind, never re-infer it
  commit        expected revision, write-ahead ledger event, KF commit, sha256 read-back (C.8)
  limits        C.16, plus a per-account open-proposal ceiling, a global ceiling below the broker's
                preview cap, and a per-account daily commit quota (N4)
  shared (A1)   RB-11 Amendment A1 (owner ruling E258(2)): non-project notes. The base compartment
                kf:shared (the root of knowledge/shared/ only) joins W(account) for the accounts on the
                shared-area writer list. 549cc51f (E298, E299, E310): the list is the applied lifecycle
                snapshot's `shared_writers` element when the snapshot carries it, and then the deployment's
                governor.shared_notes.accounts is IGNORED; only a snapshot without the element falls back to
                that config list (transition release; absent block = nobody, fail closed). A malformed element
                denies the whole snapshot, never a fallback. One log line per generation names the source.
                Without task context its implicit basis is kf:shared itself (the explicit act); in task
                context, or with a narrower declared basis, the INTERSECTION rule refuses it. Curator
                navigation files (moc-*, hub-*) and the shared sub-folders are never written: a rendered
                reserved name is refused `reserved_name` for every target kind.

Two write targets (default store design 8.1 [C6], build row N4; a deployment setting, `governor.target`): `kf` (the
default, everything above) and `native`, RelayBrain's own PostgreSQL store (governor_native.py). Both share every
check above: the wire, the assertion, the relay-side authority (shared_writers included, owner ruling E438(4)), the
INTERSECTION rule, the ceilings and the secret pre-scan; only the write, the read-back and where the proposal state
lives (SQLite beside the relay's lifecycle store for `kf`, schema rb_governor for `native`) differ.

RelayBrain stores proposal METADATA only (hashes, ids, compartment ids, the audience digest). The
rendered bytes live in a process-memory cache for the proposal's life and nowhere else (C.1): a restart
turns open proposals into `proposal_expired`, as the broker's own previews die with its process.
The relay credential is read per call from its file, sent only to the configured broker, never logged,
never returned and never put into an exception.
"""
import base64, collections, contextlib, datetime, functools, hashlib, http.client, json, logging, math, os, pathlib, re, secrets, shutil, socket, sqlite3, tempfile, threading, time
import urllib.error, urllib.request, uuid
from pathlib import Path
from .control import Denied, AuditUnavailable, StoreUnavailable, BASIS_KINDS
from .security import AssertionRefused, admits, WRITE_OPS
from .drivers.fabric import note_ref, ref_path, excluded, split_frontmatter, _OPENER
from . import governor_native
from . import compartment_fields as _compartment_fields
from .governor_native import NATIVE_SENTENCE, NATIVE_WRITERS
from .foundation import blobstore
from .foundation.blobstore import CasWriter
from .foundation.postgres.notes import (
    PUBLIC_STABLE_ID as PUBLIC_STABLE,
    SHARED_STABLE_ID as SHARED_STABLE,
    is_note_ref,
    new_note_ref,
    note_category,
)

_LOG = logging.getLogger("relaybrain.governor")

PROTOCOL_VERSION = 1
MAX_CONTENT_BYTES = 262144        # E499(2): 256 KiB note body limit (amends RB-11 32 KiB)
MAX_TITLE = 200
MAX_TAGS = 16
MAX_BASIS = 25
MAX_LINKS = 200
MAX_ANCHOR = 200
MAX_NONCE = 128
MAX_PROPOSAL_TTL = 540            # below the broker's 600 s preview life (F12)
_TAG = re.compile(r"[a-z0-9-]{1,32}")
_NOTE_TYPE = re.compile(r"[a-z][a-z0-9-]{0,31}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_FM = re.compile(rb"^---\r?\n(.*?\n)---\r?\n", re.S)
_ACCOUNT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_GOV_LINK = re.compile(r"\[((?:\\[\[\]\\]|[^\[\]\r\n])*)\]\(((?:rh-handle:|relayhall:|sha256:|rb:link/)[^()\s]*)\)")
_UNESCAPE_ANCHOR = re.compile(r"\\([\\\[\]])")
RETIRE_EFFECT = "this note will disappear from search and reading"
# The D-2 propose fields. A core that signs the `via` claim speaks the D-2 door (it sends these fields only to a source
# whose registered descriptor declares the D-2 door, and it knows the D-2 refusal codes). A write assertion without
# `via` comes from a core that predates D-2: that propose is read exactly as before D-2 (no D-2 field, no governed-link
# parsing, so no D-2 refusal code), which keeps either deploy order free of answers that core cannot read.
D2_PROPOSE_FIELDS = frozenset({"retire", "links", "nonce"})
SHARED_ROOT = "knowledge/shared/"   # A1: Governor shared notes live directly here, never in a sub-folder
PUBLIC_ROOT = "knowledge/public/"   # K2: Governor public notes live directly here, never in a sub-folder
SHARED_STABLES = frozenset({SHARED_STABLE, "kf:shared"})
PUBLIC_STABLES = frozenset({PUBLIC_STABLE, "kf:public"})
MAX_SHARED_ACCOUNTS = 64
ALL_KINDS = {"version": 2, "kinds": ["code", "data", "docs"]}
WRITERS = "RelayBrain Governor (one Knowledge Fabric credential) on behalf of RelayHall accounts"
KF_SENTENCE = {
    "private": ("Both household actors' private-DM credentials can read this on the Knowledge Fabric plane "
                "(household cross-read)"),
    "base": ("Every Knowledge Fabric credential with content reads can read this on the Knowledge Fabric plane, "
             "including the LiteLLM MCP (read-only)"),
}
# E260(2): a shared-area preview opens its audience block with one plain sentence (everyone reads it, never
# private) and names the approved writer list (the list that decided, snapshot or config; ids cut to 8 characters).
# Preview text only: never in the note bytes, never in the preview digest. Private and project previews
# keep KF_SENTENCE and WRITERS unchanged.
SHARED_STATEMENT = ("Shared area: everyone can read this note (every RelayHall account this source admits and every "
                    "Knowledge Fabric reader credential); it is never private. Writers: the approved shared-area list "
                    "({writers})")
SHARED_WRITERS = ("RelayBrain Governor (one Knowledge Fabric credential) on behalf of the approved shared-area list "
                  "({writers})")
PUBLIC_STATEMENT = ("Public area: everyone can read this note (every RelayHall account this source admits and every "
                    "Knowledge Fabric reader credential); it is never private. Writers: the approved public-area list "
                    "({writers})")
PUBLIC_WRITERS = ("RelayBrain Governor (one Knowledge Fabric credential) on behalf of the approved public-area list "
                  "({writers})")
KF_LEVEL = {"private": 0, "base": 1}   # PRIV(x) is a strict subset of BASE (C.6)

# C.11 + notes design v1.2 §3 / §4.1 (N-R2-3) + DD-2 (§3.4): the closed refusal list and its HTTP statuses.
STATUS = {"assertion_invalid": 403, "unavailable": 503, "target_not_writable": 403, "no_private_scope": 403,
          "audience_exceeds_basis": 403, "basis_unreadable": 403, "not_own_note": 403, "content_invalid": 400,
          "content_secret_suspect": 403, "audience_changed": 409, "preview_mismatch": 409,
          "revision_conflict": 409, "proposal_expired": 410, "egress_blocked": 403, "daily_cap": 429,
          "commit_unverified": 502, "internal_error": 500, "reserved_name": 403,
          "link_not_readable": 403, "link_revision_required": 400, "link_revision_invalid": 400,
          "unsupported_on_target": 409,
          "media_type_unsupported": 415, "media_mismatch": 415, "length_mismatch": 422, "digest_mismatch": 422,
          "too_large": 413, "active_content": 422, "encrypted": 422, "structure_limit": 422,
          "inspection_failed": 422, "staging_full": 429, "daily_bytes": 429, "store_full": 507,
          "target_mismatch": 400, "not_released_by_owner": 403, "task_context_shared_target_forbidden": 403}
# N3/N14: broker relay codes -> C.11 codes (the ledger keeps the broker code beside the mapped one).
KF_PREVIEW_CODES = {"cas_conflict": "revision_conflict", "not_found": "revision_conflict",
                    "project_unmapped": "target_not_writable", "scope_denied": "target_not_writable",
                    "not_own_note": "not_own_note", "preview_cap": "unavailable", "writes_disabled": "unavailable",
                    "reserved_name": "reserved_name"}
KF_COMMIT_CODES = {"preview_unknown": "proposal_expired", "preview_expired": "proposal_expired",
                   "cas_conflict": "revision_conflict", "egress_blocked": "egress_blocked", "daily_cap": "daily_cap",
                   "writes_disabled": "unavailable"}
KF_KNOWN = ("relay_headers_invalid", "relay_read_refused", "writes_disabled", "scope_denied", "project_unmapped",
            "content_invalid", "content_has_frontmatter", "not_found", "not_own_note", "cas_conflict", "preview_cap",
            "preview_unknown", "preview_expired", "daily_cap", "egress_blocked", "path_escape", "reserved_name")
SETTINGS = {"credential_file", "proposal_ttl_seconds", "kf_timeout_seconds", "request_deadline_seconds",
            "open_per_account", "open_total", "daily_commits_per_account", "shared_notes", "target", "native",
            "documents", "digester", "clamav"}
TARGETS = ("kf", "native")
DOC_STORES = ("native",)
SPLIT_FORBIDDEN_DOC_KEYS = frozenset({"cas_root", "staging_dir", "digester_socket", "digester_uid"})
# The `governor.digester` block: the supervisor socket, its uid (SO_PEERCRED), and the layout path the digester image
# runs (document door design 7.1: "docling" with layout weights, "text" for the weight-free pypdfium2/python-docx/
# Tesseract path). The layout is only declared (descriptor 12.1); the digester picks its parser itself.
DIGESTER_KEYS = frozenset({"socket", "uid", "layout"})
DOC_LAYOUTS = ("docling", "text")
DOC_REF_RE = re.compile(r"^doc/[0-9a-f]{32}$")
from . import parsers as _parsers

DOC_ALLOWED_MEDIA_TYPES = _parsers.ALLOWED_MEDIA_TYPES
DOC_AUDIO_VIDEO_MEDIA_TYPES = _parsers.AUDIO_VIDEO_MEDIA_TYPES
DOC_TEXT_MEDIA_TYPES = _parsers.TEXT_MEDIA_TYPES
MEDIA_DEFAULT_MAX_BYTES = 256 * 1024 * 1024
MEDIA_HARD_MAX_BYTES = 256 * 1024 * 1024
MEDIA_FLOOR_MAX_BYTES = 1024 * 1024
MEDIA_CHUNK_BYTES = blobstore.LARGE_MEDIA_CHUNK_BYTES
MEDIA_DEFAULT_MAX_OPEN_PER_ACCOUNT = 1
MEDIA_DEFAULT_MAX_OPEN_GLOBAL = 2
MEDIA_TTL_BASE_SECONDS = 540
MEDIA_TTL_STEP_BYTES = 16 * 1024 * 1024
MEDIA_TTL_PER_STEP_SECONDS = 60
DOC_MAX_META_HEADER_BYTES = 4096
DOC_MAX_FILENAME_BYTES = 255
DOC_SAMPLE_MAX_BYTES = 2048
DOC_DEFAULT_MAX_BYTES = 10 * 1024 * 1024
DOC_HARD_MAX_BYTES = 16 * 1024 * 1024
DOC_FLOOR_MAX_BYTES = 1024 * 1024
DOC_DEFAULT_MAX_OPEN_PER_ACCOUNT = 8
DOC_DEFAULT_MAX_STAGED_ACCOUNT = 128 * 1024 * 1024
DOC_DEFAULT_MAX_STAGED_GLOBAL = 512 * 1024 * 1024
DOC_DEFAULT_DAILY_BYTES = 1024 * 1024 * 1024
DOC_DEFAULT_LIFETIME_BYTES = 10 * 1024 * 1024 * 1024
DOC_DEFAULT_MIN_FREE_BYTES = 2 * 1024 * 1024 * 1024
DOC_FLOOR_MIN_FREE_BYTES = 1024 * 1024 * 1024
_BIDI_CONTROLS = frozenset({
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
})


def shared_accounts(value):
    """A1 (C.8): the `shared_notes` block -> the accounts that may write kf:shared. Absent -> nobody (fail
    closed). Present -> exactly {"accounts": [1..64 distinct lowercase canonical UUIDs]}; anything else refuses
    start-up, as every invalid governor setting does."""
    if value is None:
        return frozenset()
    accounts = value.get("accounts") if isinstance(value, dict) and set(value) == {"accounts"} else None
    if (not isinstance(accounts, list) or not 1 <= len(accounts) <= MAX_SHARED_ACCOUNTS
            or not all(isinstance(a, str) and _ACCOUNT_ID.fullmatch(a) for a in accounts)
            or len(set(accounts)) != len(accounts)):
        raise ValueError("invalid governor shared_notes")
    return frozenset(accounts)


def shared_writer_list(accounts):
    """E260(2): "1 account: <8 chars>\u2026" or "2 accounts: <8>\u2026, <8>\u2026" (sorted; ids cut to 8 characters)."""
    ids = sorted(accounts)
    return f"{len(ids)} account{'' if len(ids) == 1 else 's'}: " + ", ".join(a[:8] + "\u2026" for a in ids)


def in_shared_root(path):
    """A1 (C.3): directly in knowledge/shared/, never in hubs, wrap-ups, canonical or any other sub-folder."""
    return isinstance(path, str) and path.startswith(SHARED_ROOT) and path.count("/") == SHARED_ROOT.count("/")


def in_public_root(path):
    """K2: directly in knowledge/public/, never in any sub-folder."""
    return isinstance(path, str) and path.startswith(PUBLIC_ROOT) and path.count("/") == PUBLIC_ROOT.count("/")


def _resolved_target_echo(target):
    if target.kind in ("group", "project"):
        return {"kind": target.kind, "stable_id": target.stable_id}
    if target.kind == "base" and target.stable_id in PUBLIC_STABLES:
        return {"kind": "public", "stable_id": None}
    if target.kind == "base":
        return {"kind": "base", "stable_id": None}
    return {"kind": "personal", "stable_id": None}


class Refusal(Exception):
    """One C.11 / DD-2 refusal. `reason` is the ledger reason (it may be finer than the code), `kf_code` the
    broker's relay code when the broker refused, `ref` and `compartment` the written ref and its target
    compartment for commit_unverified (the core seals the two into a readable handle)."""

    def __init__(self, code, *, reason=None, kf_code=None, ref=None, compartment=None, status=None, detail=None, scan=None):
        super().__init__(code)
        self.code, self.reason, self.kf_code, self.ref = code, reason or code, kf_code, ref
        self.compartment = compartment
        self.status = status
        self.detail = detail
        self.scan = scan


Target = collections.namedtuple("Target", "cid kind label stable_id actor prefix")


def commit_compartment(target):
    """The `compartment` object of BOTH commit answers, `committed` (C.2) and the `commit_unverified`
    refusal (C.8 step 6): the target's opaque id and its label cut to 128 characters. One builder, so the
    two answers cannot disagree about where the note was written."""
    return {"id": target.cid, "label": target.label[:128]}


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


def secret_suspect(text):
    """True when `text` carries a credential-shaped value (C.11 as amended by E140): a PEM block header, a
    JWT, an X-KF-Credential or Bearer string with a token value, the RelayHall credential shape, a bare
    64-hex value its block does not mark as a digest (or one labelled as a credential), or a bare token of
    32+ characters whose entropy and case mixing are a random token's against its own alphabet (or a 40+
    run inside it that is not mixed-case itself and is above 4.5 bits, as the base refused, or random against
    its own alphabet; or the value it assigns with `=`, random against its own alphabet). A false positive
    refuses; it never passes a secret."""
    return secret_rule(text) is not None


def _fm_lines(raw):
    m = _FM.match(raw if isinstance(raw, bytes) else raw.encode("utf-8"))
    return [ln.rstrip(b"\r").decode("utf-8", "replace") for ln in m.group(1).split(b"\n")] if m else None


_FM_OPENER = re.compile(r"﻿?\s*---[ \t]*(?:\r?\n|$)")


def _opens_with_frontmatter(content):
    """C.2: the first non-blank line (after an optional BOM) is a `---` frontmatter opener."""
    return _FM_OPENER.match(content) is not None


# dd59ef60: the Knowledge Fabric broker names a relay capture `<slug(title)>--<6 hex>.md`; this is its slug rule,
# written out here (letters, digits, Polish letters, spaces and hyphens kept; lower case; spaces to hyphens; runs of
# hyphens collapsed; 60 characters; empty -> "note"). Used only to refuse a reserved stem before any broker call.
_SLUG_DROP = re.compile(r"[^a-zA-Z0-9\u0105\u0107\u0119\u0142\u0144\u00f3\u015b\u017a\u017c"
                        r"\u0104\u0106\u0118\u0141\u0143\u00d3\u015a\u0179\u017b -]")


def capture_stem(title):
    s = _SLUG_DROP.sub("", title).strip().lower().replace(" ", "-")
    return re.sub(r"-+", "-", s)[:60] or "note"


def _iso(epoch):
    return datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _setting(settings, key, default, low, high):
    value = settings.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
        raise ValueError("invalid governor setting " + key)
    return value


def _fence_document_sample(text: str) -> str:
    sentinel = secrets.token_hex(12)
    return f"BEGIN_UNTRUSTED_DATA_{sentinel}\n{text}\nEND_UNTRUSTED_DATA_{sentinel}"


def _truncate_utf8(text: str, max_bytes: int = DOC_SAMPLE_MAX_BYTES) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    cut = raw[:max_bytes]
    while cut and (cut[-1] & 0xC0) == 0x80:
        cut = cut[:-1]
    if cut:
        lead = cut[-1]
        seq_len = 1
        if (lead & 0xE0) == 0xC0:
            seq_len = 2
        elif (lead & 0xF0) == 0xE0:
            seq_len = 3
        elif (lead & 0xF8) == 0xF0:
            seq_len = 4
        if seq_len > 1:
            cut = cut[:-1]
    return cut.decode("utf-8", "ignore")


def _sanitize_filename(raw_name) -> str | None:
    if raw_name is None:
        return None
    if not isinstance(raw_name, str):
        raise Refusal("content_invalid")
    try:
        encoded = raw_name.encode("utf-8")
    except UnicodeEncodeError:
        raise Refusal("content_invalid") from None
    if not 1 <= len(encoded) <= DOC_MAX_FILENAME_BYTES:
        raise Refusal("content_invalid")
    base = raw_name.replace("\\", "/").rsplit("/", 1)[-1]
    cleaned = "".join(
        ch for ch in base if ord(ch) >= 0x20 and ord(ch) != 0x7F and ch not in _BIDI_CONTROLS
    ).strip()
    if not cleaned:
        raise Refusal("content_invalid")
    return cleaned


def _decode_doc_meta(meta_header: str) -> dict:
    if not isinstance(meta_header, str) or not meta_header or len(meta_header) > DOC_MAX_META_HEADER_BYTES:
        raise Refusal("content_invalid")
    pad = "=" * ((4 - len(meta_header) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode((meta_header + pad).encode("ascii"))
    except Exception:
        raise Refusal("content_invalid") from None
    if len(raw) > DOC_MAX_META_HEADER_BYTES:
        raise Refusal("content_invalid")
    try:
        meta = json.loads(raw.decode("utf-8"))
    except Exception:
        raise Refusal("content_invalid") from None
    if not isinstance(meta, dict):
        raise Refusal("content_invalid")
    allowed = {"media_type", "target", "attached_to", "original_filename", "basis"}
    if set(meta) - allowed or "media_type" not in meta or not isinstance(meta["media_type"], str):
        raise Refusal("content_invalid")
    return meta


_ZIP_LEAD = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_CFBF_LEAD = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",)
DOC_BINARY_MAGIC = {
    "application/pdf": (b"%PDF-",),
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": _ZIP_LEAD,
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": _ZIP_LEAD,
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": _ZIP_LEAD,
    "image/png": (b"\x89PNG\r\n\x1a\n",),
    "image/jpeg": (b"\xff\xd8\xff",),
    "image/gif": (b"GIF87a", b"GIF89a"),
    "image/webp": (b"RIFF",),
    "image/tiff": (b"II*\x00", b"MM\x00*"),
    "application/zip": _ZIP_LEAD,
    "application/x-zip-compressed": _ZIP_LEAD,
    "application/vnd.oasis.opendocument.text": _ZIP_LEAD,
    "application/vnd.oasis.opendocument.spreadsheet": _ZIP_LEAD,
    "application/vnd.oasis.opendocument.presentation": _ZIP_LEAD,
    "application/x-7z-compressed": (b"7z\xbc\xaf\x27\x1c",),
    "application/gzip": (b"\x1f\x8b",),
    "application/x-gzip": (b"\x1f\x8b",),
    "application/x-bzip2": (b"BZh",),
    "application/x-xz": (b"\xfd7zXZ\x00",),
    "application/msword": _CFBF_LEAD,
    "application/vnd.ms-excel": _CFBF_LEAD,
    "application/vnd.ms-powerpoint": _CFBF_LEAD,
    "image/vnd.adobe.photoshop": (b"8BPS",),
    "application/postscript": (b"%!",),
}
# Stored-only binary types whose magic signature sits past offset 16 (e.g. tar at 257, heic ftyp, raw, octet-stream):
# validated inside the sandboxed digester (`parsers.probe_document`) rather than a 16-byte head prefix.
_LATE_OFFSET_MAGIC_TYPES = frozenset({
    "application/x-tar",
    "image/heic",
    "image/heif",
    "image/x-adobe-dng",
    "image/x-canon-cr2",
    "image/x-nikon-nef",
    "image/x-sony-arw",
    "application/vnd.sketchup.skp",
    "application/x-indesign",
    "application/octet-stream",
})
DOC_PROBE_CHECKS = ("type", "structure", "active-content", "encryption", "secret-scan", "malware")


def binary_magic_ok(head: bytes, media_type: str) -> bool:
    """Declared binary type vs leading magic bytes only (MM-2 C.6 rule). It says nothing about structure, active
    content or encryption: those verdicts come from the DD-3 digester probe, never from this process."""
    if _parsers.inspect_refused_magic(head, media_type) is not None:
        return False
    if media_type in DOC_AUDIO_VIDEO_MEDIA_TYPES:
        ok_av, _ = _parsers.verify_magic_bytes(head, media_type)
        return ok_av
    if media_type in _LATE_OFFSET_MAGIC_TYPES and head:
        return True
    prefixes = DOC_BINARY_MAGIC.get(media_type)
    if prefixes is None or not head.startswith(prefixes):
        return False
    return media_type != "image/webp" or head[8:12] == b"WEBP"


def probe_document_file(path: pathlib.Path, media_type: str) -> dict:
    """In-process probe for TEXT originals only (§5, §8.2): UTF-8 or UTF-16 as cas_text checks, the whole text
    returned for the governor's full secret pre-scan. Every binary type is refused `media_type_unsupported` here:
    parsing PDF, DOCX, XLSX, PPTX or image bytes is the DD-3 digester's job inside its sandbox (§7.3), and a
    raw-bytes regex cannot honestly say `clean` about active content, structure or encryption (review round 1, blocker 3)."""
    if media_type not in DOC_TEXT_MEDIA_TYPES:
        raise Refusal("media_type_unsupported")
    data = path.read_bytes()
    refused = _parsers.inspect_refused_magic(data, media_type)
    if refused is not None:
        raise Refusal(refused[0])
    if data.startswith(_parsers._BINARY_MAGIC_PREFIXES) or (len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"):
        raise Refusal("media_mismatch")
    try:
        full_text, enc = _parsers.decode_text_bytes(data)
    except ValueError:
        raise Refusal("media_mismatch") from None
    sample_src = (
        _parsers.cap_csv_rows(full_text, delimiter="\t" if media_type == "text/tab-separated-values" else ",")[0]
        if media_type in _parsers.CSV_MEDIA_TYPES
        else full_text
    )
    scan_list = [
        {"check": "type", "result": f"verified ({media_type}: {enc}, no binary NUL)"},
        {"check": "structure", "result": "not applicable (text)"},
        {"check": "active-content", "result": "not applicable (text)"},
        {"check": "encryption", "result": "not applicable (text)"},
        {"check": "secret-scan", "result": "clean (full)"},
        {"check": "malware", "result": "not scanned (no engine in this release)"},
    ]
    return {
        "pages": None,
        "dimensions": None,
        "sample_unfenced": _truncate_utf8(sample_src, DOC_SAMPLE_MAX_BYTES),
        "full_text": full_text,
        "scan": scan_list,
    }


def make_digester_probe(socket_path, *, expected_supervisor_uid: int = 0):
    """Wire `digester.DigesterClient` (`probe_path`) to `Governor.digester` (§5, §7.3, DD-3/DD-8)."""
    from . import digester as _digester, parsers as _parsers

    if not isinstance(socket_path, (str, pathlib.Path)) or not str(socket_path).startswith("/"):
        raise ValueError("invalid digester socket path")
    if isinstance(expected_supervisor_uid, bool) or not isinstance(expected_supervisor_uid, int) or not (0 <= expected_supervisor_uid < (1 << 31)):
        raise ValueError("invalid digester uid")
    client = _digester.DigesterClient(socket_path, expected_supervisor_uid=expected_supervisor_uid)

    def _probe(path, media_type):
        try:
            res = client.probe_path(path, media_type)
        except _digester.DigesterBusyError:
            raise Refusal("unavailable", reason="digester_busy") from None
        except (_digester.DigesterProtocolError, OSError):
            raise Refusal("inspection_failed") from None
        if res.status != "ok":
            code = res.code if isinstance(res.code, str) and res.code in STATUS else "inspection_failed"
            raise Refusal(code)
        scan = []
        for item in res.scan:
            chk = item.get("check", "")
            val = item.get("result", "")
            if chk.startswith("secret-scan (") and chk.endswith(")"):
                qual = chk[len("secret-scan "):]
                chk = "secret-scan"
                val = f"{val} {qual}"
            scan.append({"check": chk, "result": val})
        sample = "" if (res.digestion == "ocr" or res.sample == _parsers.SCANNED_PDF_SAMPLE_PLACEHOLDER) else res.sample
        return {
            "pages": res.pages,
            "dimensions": res.dimensions,
            "sample_unfenced": sample,
            "scan": scan,
        }

    return _probe


def _probe_answer_scan(probe) -> list:
    """The declared `scan` list of a probe answer, or `inspection_failed`. There is no default list: a check
    nobody ran is never reported (§5, §7.3 'the caller checks ... the declared fields only')."""
    scan = probe.get("scan") if isinstance(probe, dict) else None
    if (not isinstance(scan, list) or [item.get("check") if isinstance(item, dict) else None for item in scan]
            != list(DOC_PROBE_CHECKS)
            or not all(isinstance(item.get("result"), str) and 0 < len(item["result"]) <= 200 and set(item) == {"check", "result"}
                       for item in scan)):
        raise Refusal("inspection_failed")
    pages, dims, sample = probe.get("pages"), probe.get("dimensions"), probe.get("sample_unfenced")
    if (not (pages is None or (type(pages) is int and 0 <= pages <= 2000))
            or not (dims is None or (isinstance(dims, dict) and set(dims) == {"width", "height"}
                                     and all(type(v) is int and v >= 1 for v in dims.values())))
            or not (sample is None or isinstance(sample, str))
            or not (probe.get("full_text") is None or isinstance(probe.get("full_text"), str))):
        raise Refusal("inspection_failed")
    return [dict(item) for item in scan]


class Governor:
    def __init__(self, control, guardian, service, driver, settings, *, transport=None, native_connect=None, cas_backend=None, clamav_config=None):
        if not isinstance(settings, dict) or set(settings) - SETTINGS:
            raise ValueError("invalid governor settings")
        target = settings.get("target", "kf")
        if target not in TARGETS:
            raise ValueError("invalid governor target")
        self.control, self.guardian, self.service, self.driver = control, guardian, service, driver
        doc_cfg_raw = settings.get("documents")
        if doc_cfg_raw is not None and not isinstance(doc_cfg_raw, dict):
            raise ValueError("invalid governor documents settings")
        has_doc_store = doc_cfg_raw is not None and "store" in doc_cfg_raw
        self.native = None
        self.doc_store = None
        self.doc_state = None
        self.doc_accounts = None
        self.split = False                            # notes on the Knowledge Fabric, documents native (_build_split_store)
        if target == "native":
            # N4 (8.1 [C6]): the native store is the write target. No broker credential; the write login and the
            # read login are two files (governor_native.check_settings), and neither may be the kf read credential.
            from .governor_native import NativeStore, PgState
            if has_doc_store:
                raise ValueError("invalid governor documents store")
            if "credential_file" in settings or not isinstance(settings.get("native"), dict):
                raise ValueError("invalid governor native settings")
            eff_dep = control.deployment if getattr(control, "is_pg_authority", False) else guardian.issuer
            eff_cas_backend = cas_backend if cas_backend is not None else getattr(service, "cas_backend", None)
            self.native = NativeStore(control, eff_dep, settings["native"], connect=native_connect, cas_backend=eff_cas_backend)
            if getattr(driver, "credential_file", None) in (self.native.write_file, self.native.credential_file):
                raise ValueError("the governor write credential must not be the read credential")
            self.credential_file = self.native.write_file
            self.broker_url = None
            self.identity = None
            self.deployment = eff_dep
            # G1 (stand-alone design v0.2, slice S2): the split's document posture carries into native mode. A
            # `documents.accounts` list keeps documents to those Accounts and to their personal targets; "*" keeps
            # its split condition (document erasure on). Absent, every Account may write documents, as before; the
            # personal-only rule for binary documents (_doc_binary_admitted) holds in every case.
            if doc_cfg_raw is not None and "accounts" in doc_cfg_raw:
                self.doc_accounts = self._parse_doc_accounts(doc_cfg_raw["accounts"], service)
        else:
            if has_doc_store:
                if doc_cfg_raw.get("store") not in DOC_STORES:
                    raise ValueError("invalid governor documents store")
                if not isinstance(settings.get("native"), dict):
                    raise ValueError("invalid governor native settings")
            elif "native" in settings:
                raise ValueError("invalid governor settings")
            cred = settings.get("credential_file")
            if not isinstance(cred, str) or not cred.startswith("/"):
                raise ValueError("invalid governor credential_file")
            # N6: RelayBrain holds two Knowledge Fabric credentials, the RB-5 read one and this write one.
            if cred == getattr(driver, "credential_file", None):
                raise ValueError("the governor write credential must not be the read credential")
            self.credential_file = cred
            self.broker_url = driver.broker_url        # one broker for the write and the read-back (DEV-DEPLOY)
            self.identity = driver.identity
            self.deployment = driver.deployment
        self.ttl = int(_setting(settings, "proposal_ttl_seconds", MAX_PROPOSAL_TTL, 30, MAX_PROPOSAL_TTL))
        self.kf_timeout = float(_setting(settings, "kf_timeout_seconds", 4.0, 0.1, 30.0))
        # 7 s by default: a whole commit (broker commit and read-back included) answers inside the core's 8 s dial.
        self.deadline_seconds = float(_setting(settings, "request_deadline_seconds", 7.0, 0.5, 30.0))
        self.open_per_account = int(_setting(settings, "open_per_account", 20, 1, 20))
        self.open_total = int(_setting(settings, "open_total", 40, 1, 49))     # below KF_PREVIEW_CAP 50
        self.daily_commits = int(_setting(settings, "daily_commits_per_account", 100, 1, 400))
        self.shared_accounts = shared_accounts(settings.get("shared_notes"))       # A1 (C.1, C.8): the fallback
        self.shared_cid = (self.native or driver).base_ids["shared"]
        self.public_cid = (self.native or driver).base_ids["public"]
        # Slice M (design v3 Q15 A): with `legacy_base_owner` set on the kf driver the shared area is retired: it is
        # never a write target (alias, opaque id or a stored note's own compartment) and old-area notes are never revised.
        self.legacy = getattr(driver, "legacy", None) if driver is not None else None
        self._writer_source = None                    # (generation, source) last logged by _shared_writers
        self._writer_source_lock = threading.Lock()
        self._transport = transport or self._http
        self._bytes = {}                              # proposal id -> (expires epoch, rendered bytes)
        self._meta = {}                               # proposal id -> {"retire": bool, "authority": str, "links": list}
        self._nonces = {}                             # (account, nonce) -> (expires epoch, req_fp, proposal_id)
        self._lock = threading.Lock()
        # Proposal state: SQLite beside the relay's lifecycle store (kf), or PostgreSQL schema rb_governor (native, 8.1).
        if self.native is not None:
            self.state = PgState(self.native, control)
            self.doc_store = self.native
            self.doc_state = self.state
        elif getattr(control, "is_pg_authority", False):
            from .foundation.postgres.governor_authority import PgKfState  # noqa: PLC0415
            self.state = PgKfState(control)
        else:
            self.state = _SqliteState(control)
        if self.native is None and has_doc_store:
            self._build_split_store(
                control, service, driver, settings, doc_cfg_raw,
                native_connect=native_connect, cas_backend=cas_backend,
            )
        # DD-2 Document Door configuration & runtime state (native store only; §4, §5)
        self._doc_meta = {}                           # proposal_id -> envelope metadata for active proposals
        self._inflight_doc_streams = {}               # account -> (count, bytes) currently streaming
        self._inflight_doc_bytes_global = 0           # total bytes currently streaming across all accounts
        self._inflight_media_streams = {}             # account -> count currently streaming large media
        self._inflight_media_global = 0               # total count currently streaming large media
        self._free_bytes_fn = None
        # DD-3 wires the sandboxed digester client here: a callable (staged path, media type) -> probe answer
        # ({pages, dimensions, sample_unfenced, scan}) or a Refusal. Until then (None) every binary type is refused
        # `media_type_unsupported` before the body is read, so no un-scanned binary is ever committed (§5).
        self.digester = None
        self.doc_layout = "docling"
        self._probe_fn = self._probe_document
        self._janitor_stop = threading.Event()
        self._janitor_thread = None
        doc_cfg = settings.get("documents") or (self.doc_store.documents_cfg if self.doc_store is not None else None) or {}
        dig_cfg = settings.get("digester")
        if dig_cfg is not None:
            if not isinstance(dig_cfg, dict) or set(dig_cfg) - DIGESTER_KEYS or "socket" not in dig_cfg:
                raise ValueError("invalid governor digester settings")
            if dig_cfg.get("layout", "docling") not in DOC_LAYOUTS:
                raise ValueError("invalid governor digester layout")
            dig_socket = dig_cfg["socket"]
            dig_uid = dig_cfg.get("uid", 0)
            self.doc_layout = dig_cfg.get("layout", "docling")
        else:
            dig_socket = doc_cfg.get("digester_socket")
            dig_uid = doc_cfg.get("digester_uid", 0)
        cas_root = self.doc_store.cas_root if self.doc_store is not None else getattr(service, "cas", None)
        staging_dir = self.doc_store.staging_dir if self.doc_store is not None else (
            pathlib.Path(cas_root).parent / "staging" if cas_root else None
        )
        self.doc_ocr = bool(doc_cfg.get("ocr", True))
        self.doc_digestion_settings = doc_cfg.get("digestion") if isinstance(doc_cfg.get("digestion"), dict) else None
        self.doc_writes_enabled = bool(doc_cfg.get("enabled", True))
        self.configure_documents(
            cas_root=doc_cfg.get("cas_root", cas_root),
            staging_dir=doc_cfg.get("staging_dir", staging_dir),
            max_bytes=int(doc_cfg.get("max_bytes", DOC_DEFAULT_MAX_BYTES)),
            max_open_proposals_per_account=int(doc_cfg.get("max_open_proposals_per_account", DOC_DEFAULT_MAX_OPEN_PER_ACCOUNT)),
            max_staged_bytes_per_account=int(doc_cfg.get("max_staged_bytes_per_account", DOC_DEFAULT_MAX_STAGED_ACCOUNT)),
            max_staged_bytes_global=int(doc_cfg.get("max_staged_bytes_global", DOC_DEFAULT_MAX_STAGED_GLOBAL)),
            daily_bytes=int(doc_cfg.get("daily_bytes", DOC_DEFAULT_DAILY_BYTES)),
            lifetime_bytes=int(doc_cfg.get("lifetime_bytes", DOC_DEFAULT_LIFETIME_BYTES)),
            project_quotas=doc_cfg.get("project_quotas"),
            min_free_bytes=int(doc_cfg.get("min_free_bytes", DOC_DEFAULT_MIN_FREE_BYTES)),
            digester_socket=dig_socket,
            digester_uid=dig_uid,
            media_max_bytes=int(doc_cfg.get("media_max_bytes", MEDIA_DEFAULT_MAX_BYTES)),
            media_max_open_per_account=int(doc_cfg.get("media_max_open_proposals_per_account", MEDIA_DEFAULT_MAX_OPEN_PER_ACCOUNT)),
            media_max_open_global=int(doc_cfg.get("media_max_open_proposals_global", MEDIA_DEFAULT_MAX_OPEN_GLOBAL)),
        )
        self.malware_scanner = None
        self._clamav_explicit_off = False
        eff_clamav = clamav_config if clamav_config is not None else settings.get("clamav")
        if eff_clamav is not None:
            self.configure_clamav(eff_clamav)
        try:
            self.startup_expire_documents()
        except Exception:
            pass

    def descriptor_write(self):
        """Exact knowledgeSource.write capability block matching current runtime configuration (E1119, E1120)."""
        if getattr(self, "doc_writes_enabled", True) and self.digester is not None:
            from .foundation.postgres.digestion_settings import default_settings, descriptor_digestion, validate_settings
            cfg = (validate_settings(self.doc_digestion_settings, step_up_confirmed=True)
                   if getattr(self, "doc_digestion_settings", None) is not None else default_settings())
            if getattr(self, "doc_digestion_settings", None) is None:
                cfg["ocr"]["enabled"] = bool(getattr(self, "doc_ocr", True))
            return {
                "protocol_version": 1,
                "kinds": ["note", "document"],
                "door_revision": 2,
                "document": {
                    "maxBytes": int(self.doc_max_bytes),
                    "mediaTypes": sorted(DOC_ALLOWED_MEDIA_TYPES),
                    "digestion": descriptor_digestion(cfg, layout=getattr(self, "doc_layout", "docling")),
                },
                "media": {
                    "maxBytes": int(getattr(self, "media_max_bytes", MEDIA_DEFAULT_MAX_BYTES)),
                    "mediaTypes": sorted(DOC_AUDIO_VIDEO_MEDIA_TYPES),
                },
            }
        return {"protocol_version": 1, "kinds": ["note"], "door_revision": 2}

    def configure_documents(
        self,
        *,
        cas_root=None,
        staging_dir=None,
        max_bytes: int = DOC_DEFAULT_MAX_BYTES,
        max_open_proposals_per_account: int = DOC_DEFAULT_MAX_OPEN_PER_ACCOUNT,
        max_staged_bytes_per_account: int = DOC_DEFAULT_MAX_STAGED_ACCOUNT,
        max_staged_bytes_global: int = DOC_DEFAULT_MAX_STAGED_GLOBAL,
        daily_bytes: int = DOC_DEFAULT_DAILY_BYTES,
        lifetime_bytes: int = DOC_DEFAULT_LIFETIME_BYTES,
        project_quotas: dict | None = None,
        min_free_bytes: int = DOC_DEFAULT_MIN_FREE_BYTES,
        digester_socket=None,
        digester_uid: int = 0,
        media_max_bytes: int = MEDIA_DEFAULT_MAX_BYTES,
        media_max_open_per_account: int = MEDIA_DEFAULT_MAX_OPEN_PER_ACCOUNT,
        media_max_open_global: int = MEDIA_DEFAULT_MAX_OPEN_GLOBAL,
    ):
        if isinstance(max_bytes, bool) or not DOC_FLOOR_MAX_BYTES <= max_bytes <= DOC_HARD_MAX_BYTES:
            raise ValueError("invalid documents.max_bytes")
        if isinstance(media_max_bytes, bool) or not MEDIA_FLOOR_MAX_BYTES <= media_max_bytes <= MEDIA_HARD_MAX_BYTES:
            raise ValueError("invalid documents.media_max_bytes")
        if min_free_bytes < DOC_FLOOR_MIN_FREE_BYTES:
            raise ValueError("invalid documents.min_free_bytes")
        self.doc_max_bytes = int(max_bytes)
        self.media_max_bytes = int(media_max_bytes)
        self.media_max_open_per_account = int(media_max_open_per_account)
        self.media_max_open_global = int(media_max_open_global)
        self.doc_max_open_per_account = int(max_open_proposals_per_account)
        self.doc_max_staged_account = int(max_staged_bytes_per_account)
        self.doc_max_staged_global = int(max_staged_bytes_global)
        self.doc_daily_bytes = int(daily_bytes)
        self.doc_lifetime_bytes = int(lifetime_bytes)
        self.doc_project_quotas = dict(project_quotas or {})
        self.doc_min_free_bytes = int(min_free_bytes)
        self.doc_cas_root = pathlib.Path(cas_root) if cas_root is not None else None
        self.doc_cas = None
        if self.doc_cas_root is not None and self.doc_cas_root.is_dir():
            self.doc_cas = blobstore.CasWriter(self.doc_cas_root)
        self.doc_staging_dir = pathlib.Path(staging_dir) if staging_dir is not None else None
        if self.doc_staging_dir is not None:
            try:
                if self.doc_staging_dir.parent.is_dir():
                    self.doc_staging_dir.mkdir(mode=0o700, exist_ok=True)
            except OSError:
                pass
        if digester_socket is not None:
            self.digester = make_digester_probe(digester_socket, expected_supervisor_uid=digester_uid)

    def configure_clamav(self, config):
        """Wire optional ClamAV scanner (E1261, §7); off by default."""
        from .clamav import ClamAvClient, ClamAvConfig, parse_clamav_config

        cfg = config if isinstance(config, ClamAvConfig) else parse_clamav_config(config)
        if not cfg.enabled:
            self.malware_scanner = None
            self._clamav_explicit_off = True
            return
        self._clamav_explicit_off = False
        self.malware_scanner = ClamAvClient(
            cfg.socket,
            expected_uid=cfg.uid,
            stream_max_bytes=cfg.stream_max_bytes,
            timeout_seconds=cfg.timeout_seconds,
        )

    @staticmethod
    def _with_malware_result(scan_list, result: str) -> list:
        out = []
        replaced = False
        for item in scan_list:
            row = dict(item)
            if row.get("check") == "malware":
                row["result"] = result
                replaced = True
            out.append(row)
        if not replaced:
            out.append({"check": "malware", "result": result})
        return out

    def _apply_malware_scan(self, staging_path, byte_length: int, scan_list: list) -> list:
        from .clamav import ClamAvHit, ClamAvUnavailable

        if self.malware_scanner is None:
            if self._clamav_explicit_off:
                return self._with_malware_result(scan_list, "not scanned")
            return scan_list
        try:
            verdict = self.malware_scanner.scan_path(staging_path, byte_length=byte_length)
        except ClamAvHit as hit:
            hit_scan = self._with_malware_result(scan_list, f"refused ({hit.signature})")
            raise Refusal(
                "active_content",
                reason="active_content",
                detail=f"malware: refused ({hit.signature})",
                scan=hit_scan,
            ) from None
        except ClamAvUnavailable:
            raise Refusal("unavailable", reason="unavailable") from None
        return self._with_malware_result(scan_list, verdict.scan_result)

    @staticmethod
    def _same_file(a, b):
        try:
            return os.path.samefile(a, b)
        except FileNotFoundError:
            return os.path.realpath(a) == os.path.realpath(b)

    @staticmethod
    @contextlib.contextmanager
    def _pg_pool_conn(control):
        ctx = control.connect()
        if hasattr(ctx, "__enter__"):
            with ctx as conn:
                yield conn
        else:
            try:
                yield ctx
            finally:
                try:
                    ctx.close()
                except Exception:
                    pass

    @staticmethod
    def _probe_col(row, idx, key):
        return row[key] if isinstance(row, dict) else row[idx]

    @classmethod
    def _same_database_probe(cls, control, doc_store):
        k1 = secrets.randbits(31)
        k2 = secrets.randbits(31)
        with cls._pg_pool_conn(control) as pool_conn:
            locked = False
            try:
                row = pool_conn.execute(
                    "SELECT pg_backend_pid() AS pid,"
                    " (SELECT oid FROM pg_database WHERE datname = current_database()) AS db_oid"
                ).fetchone()
                if row is None:
                    raise ValueError("split store same-database probe failed")
                pid = cls._probe_col(row, 0, "pid")
                db_oid = cls._probe_col(row, 1, "db_oid")
                if pid is None or db_oid is None:
                    raise ValueError("split store same-database probe failed")
                pool_conn.execute("SELECT pg_advisory_lock(%s::int4, %s::int4)", (k1, k2))
                locked = True
                try:
                    pool_conn.rollback()
                except Exception:
                    pass
                for opener in (doc_store.writer, doc_store.reader):
                    with opener() as conn:
                        own_row = conn.execute(
                            "SELECT oid AS db_oid FROM pg_database WHERE datname = current_database()"
                        ).fetchone()
                        if own_row is None:
                            raise ValueError("split store same-database probe failed")
                        own_oid = cls._probe_col(own_row, 0, "db_oid")
                        lock_rows = conn.execute(
                            "SELECT database AS db_oid FROM pg_locks"
                            " WHERE locktype = 'advisory' AND classid = %s::oid AND objid = %s::oid"
                            " AND objsubid = 2 AND granted AND pid = %s",
                            (k1, k2, pid),
                        ).fetchall()
                        try:
                            conn.rollback()
                        except Exception:
                            pass
                    if own_oid != db_oid or len(lock_rows) != 1:
                        raise ValueError("split store same-database probe failed")
                    lock_db_oid = cls._probe_col(lock_rows[0], 0, "db_oid")
                    if lock_db_oid != db_oid:
                        raise ValueError("split store same-database probe failed")
            except ValueError:
                raise
            except Exception as error:
                raise ValueError("split store same-database probe failed") from error
            finally:
                if locked:
                    try:
                        pool_conn.execute("SELECT pg_advisory_unlock(%s::int4, %s::int4)", (k1, k2))
                        pool_conn.rollback()
                    except Exception:
                        pass

    def _build_split_store(self, control, service, driver, settings, doc_cfg, *, native_connect=None, cas_backend=None):
        from .governor_native import NativeStore, PgState

        if not getattr(control, "is_pg_authority", False):
            raise ValueError("split document store requires pg authority")
        if SPLIT_FORBIDDEN_DOC_KEYS & set(doc_cfg):
            raise ValueError("invalid governor documents override under split")
        # E1236: `governor.digester` {socket, uid, layout} is admitted under the split (it was refused
        # while binary types were out of scope). Only through that block: the `documents.digester_*` overrides stay
        # refused above, so the digester has one source. Binary documents stay personal-only (_doc_binary_admitted).
        if "accounts" not in doc_cfg:
            raise ValueError("split document store requires documents.accounts")
        self.doc_accounts = self._parse_doc_accounts(doc_cfg["accounts"], service)

        native_cfg = settings["native"]
        raw_markers = native_cfg.get("private_markers")
        if not isinstance(raw_markers, list) or not [m.strip().casefold() for m in raw_markers if isinstance(m, str) and m.strip()]:
            raise ValueError("split document store requires non-empty private_markers")

        eff_cas_backend = cas_backend if cas_backend is not None else getattr(service, "cas_backend", None)
        doc_store = NativeStore(control, control.deployment, native_cfg, connect=native_connect, cas_backend=eff_cas_backend)
        if str(uuid.UUID(str(doc_store.store_deployment))) != str(control.deployment):
            raise ValueError("split native deployment_id must match control.deployment")
        if eff_cas_backend is None:
            service_cas = getattr(service, "cas", None)
            if service_cas is None or pathlib.Path(doc_store.cas_root).resolve() != pathlib.Path(service_cas).resolve():
                raise ValueError("split native.cas_root must match service.cas")

        driver_cred = getattr(driver, "credential_file", None)
        if not isinstance(driver_cred, str) or not driver_cred.startswith("/"):
            raise ValueError("invalid kf driver credential_file")
        cred_paths = [doc_store.write_file, doc_store.credential_file, self.credential_file, driver_cred]
        for i in range(len(cred_paths)):
            for j in range(i + 1, len(cred_paths)):
                if self._same_file(cred_paths[i], cred_paths[j]):
                    raise ValueError("the governor write credential must not be the read credential")

        self._same_database_probe(control, doc_store)
        self.doc_store = doc_store
        self.doc_state = PgState(doc_store, control)
        self.split = True

    @staticmethod
    def _parse_doc_accounts(raw_accounts, service):
        """`documents.accounts`, the same rule under the split and under the native target: a list of distinct Account
        ids -> that set; "*" -> None (every Account) and only with document erasure on; anything else refuses start-up."""
        if raw_accounts == "*":
            if getattr(service, "document_erasure", False) is not True:
                raise ValueError("split document store '*' requires document erasure")
            return None
        if (isinstance(raw_accounts, list) and len(raw_accounts) >= 1
                and all(isinstance(a, str) and _ACCOUNT_ID.fullmatch(a) for a in raw_accounts)
                and len(set(raw_accounts)) == len(raw_accounts)):
            return set(raw_accounts)
        raise ValueError("invalid governor documents accounts")

    def _doc_account_admitted(self, account):
        if self.doc_accounts is not None and account not in self.doc_accounts:
            raise Refusal("target_not_writable")

    def _doc_target_admitted(self, target):
        if self.doc_accounts is not None and target.kind != "personal":
            raise Refusal("target_not_writable")

    def _doc_binary_admitted(self, target, media_type):
        """Wherever documents are native (the split, and the native target: G1 of the stand-alone design v0.2), a
        binary document (PDF, DOCX, image, audio, video) goes to a personal target only. The private-marker scan that
        guards every non-personal document commit reads the original as UTF-8 text (split design T8), and a binary
        original has no text before digestion, so it cannot be scanned at commit. Fail closed until a design scans
        derived text before a non-personal binary document becomes readable (53e5e0ce, lane-plan L8). Keyed on the
        document store, not on the note target: flipping `target` from kf to native changes no document admission."""
        if self.doc_store is not None and media_type not in DOC_TEXT_MEDIA_TYPES and target.kind != "personal":
            raise Refusal("target_not_writable")

    # ---------------------------------------------------------------------------------- entry point
    def handle(self, verb, r):
        """-> (HTTP status, JSON body). Every refusal has the one C.11 shape and a ledger event."""
        ev = {"decision_id": str(uuid.uuid4()), "op": verb if verb in WRITE_OPS else "propose"}
        try:
            if verb not in WRITE_OPS:
                raise Refusal("content_invalid")
            if not isinstance(r, dict) or type(r.get("protocol_version")) is not int or r["protocol_version"] != PROTOCOL_VERSION:
                raise Refusal("content_invalid")
            claims = self._verify(r.get("assertion"), verb, ev)
            deadline = time.monotonic() + self.deadline_seconds
            if verb == "propose":
                return 200, self._propose(r, claims, ev, deadline)
            if verb == "preview":
                return 200, self._preview(r, claims, ev, deadline)
            return 200, self._commit(r, claims, ev, deadline)
        except Refusal as refusal:
            return self._refuse(refusal, ev)
        except AuditUnavailable:
            return STATUS["unavailable"], self._refused("unavailable")
        except Exception:
            try:
                self.state.write_event({**self._public(ev), "phase": "decision", "decision": "deny",
                                        "reason": "internal_error"})
            except Exception:
                pass
            return STATUS["internal_error"], self._refused("internal_error")

    @staticmethod
    def _refused(code, ref=None, compartment=None, detail=None, scan=None):
        body = {"protocol_version": PROTOCOL_VERSION, "status": "refused", "code": code}
        if ref is not None:
            body["ref"] = ref
        if compartment is not None:
            body["compartment"] = compartment
        if detail is not None:
            body["detail"] = detail
        if scan is not None:
            body["scan"] = scan
        return body

    def _refuse(self, refusal, ev):
        if not ev.get("_logged"):
            try:
                self.state.write_event({**{k: v for k, v in ev.items() if not k.startswith("_")},
                                        "phase": "decision", "decision": "deny", "reason": refusal.reason,
                                        "kf_code": refusal.kf_code})
            except AuditUnavailable:
                return STATUS["unavailable"], self._refused("unavailable")
        http_status = refusal.status if refusal.status is not None else STATUS[refusal.code]
        return http_status, self._refused(refusal.code, refusal.ref, refusal.compartment, refusal.detail, refusal.scan)

    # ------------------------------------------------------------------------------ identity (C.3)
    def _verify(self, assertion, verb, ev):
        try:
            claims = self.guardian.verify_write(assertion, verb)
        except AssertionRefused:
            raise Refusal("assertion_invalid") from None
        ev.update(jti=claims["jti"], sub=claims["sub"] if len(claims["sub"]) <= 256 else None,
                  task=claims.get("tsk"), project=claims.get("prj"))
        if not self.state.claim_jti(claims["jti"], claims["exp"], int(time.time())):
            raise Refusal("assertion_invalid")      # a replayed write assertion
        return claims

    def _authority(self, claims, ev):
        """-> (W, read scope, account, groups, shared-area writers that decided). Re-resolved on EVERY verb, so
        a writer removed from the list loses the shared area at its next propose, preview or commit after the
        snapshot that drops it is applied (549cc51f F2: about one 15 s export plus one 5 s refresh)."""
        try:
            W, scope, _basis, account, groups, listed = self.control.write_scope(claims)
        except Denied as error:
            # C.4: an inactive principal, stale binding, stale ACL or a denied/old snapshot is `unavailable`.
            raise Refusal("unavailable", reason="snapshot_refused" if str(error) == "snapshot" else "authority_refused") from None
        except (sqlite3.Error, OSError, StoreUnavailable):
            raise Refusal("unavailable") from None
        ev["account"] = account
        writers = self._shared_writers(listed)
        # A1 (C.1) + K2: the shared and public base compartments join W only for a listed account, and only
        # while each compartment is active and readable.
        if account in writers:
            if self.shared_cid in scope:
                W = W | {self.shared_cid}
            if self.public_cid in scope:
                W = W | {self.public_cid}
        return W, scope, account, groups, writers

    def _shared_writers(self, listed):
        """549cc51f precedence (transition release): the applied snapshot's `shared_writers` element decides
        whenever that snapshot carries it (an empty list = nobody) and governor.shared_notes.accounts is then
        ignored; only a snapshot WITHOUT the element falls back to the config list, exactly as before. A malformed
        element never reaches here: it denies the whole snapshot (Denied "snapshot" above). Logs once per
        applied generation which source decided, with the generation and a count, never an account id."""
        if listed.accounts is None:
            source, writers = "config", self.shared_accounts
        else:
            source, writers = "snapshot", listed.accounts
        with self._writer_source_lock:
            fresh = self._writer_source != (listed.generation, source)
            self._writer_source = (listed.generation, source)
        if fresh:
            _LOG.warning("governor shared-area writers decided by %s (lifecycle generation %s, %d account(s))",
                         source, listed.generation, len(writers))
        return writers

    # ------------------------------------------------------------------------ request shape (C.2)
    @staticmethod
    def speaks_d2(claims):
        """True when the write assertion carries the core's `via` claim: that core speaks the D-2 door."""
        return "via" in claims

    def _validate_propose(self, r, d2=True):
        allowed = {"protocol_version", "assertion", "title", "content", "note_type", "tags", "target", "basis",
                   "revision_of", "expected_revision"} | (D2_PROPOSE_FIELDS if d2 else frozenset())
        if set(r) - allowed:
            raise Refusal("content_invalid")     # `kind` is reserved for MM-2 attachments: v0 is notes only
        title, content = r.get("title"), r.get("content")
        if not isinstance(title, str) or not 1 <= len(title) <= MAX_TITLE:
            raise Refusal("content_invalid")
        if not isinstance(content, str) or len(content.encode("utf-8", "surrogatepass")) > MAX_CONTENT_BYTES:
            raise Refusal("content_invalid")
        try:
            content.encode("utf-8")
            title.encode("utf-8")
        except UnicodeEncodeError:
            raise Refusal("content_invalid") from None
        note_type = r.get("note_type", "note")
        tags = r.get("tags", [])
        if not isinstance(note_type, str) or not _NOTE_TYPE.fullmatch(note_type):
            raise Refusal("content_invalid")
        if (not isinstance(tags, list) or len(tags) > MAX_TAGS
                or not all(isinstance(t, str) and _TAG.fullmatch(t) for t in tags)):
            raise Refusal("content_invalid")
        target = r.get("target")
        # KF-CUT-T + K2: named targets beside the opaque compartment id. {"kind":"shared"} names kf:shared,
        # {"kind":"public"} names the public base compartment, {"kind":"project","id":<RelayHall project id>} names
        # that project's compartment, and {"kind":"group","id":<RelayHall group id>} names that group's compartment.
        # All are naming aliases: _resolve_target turns them into the row the opaque form would name, and the same
        # _as_target and W checks decide them.
        if target is not None and not (isinstance(target, dict) and (
                target == {"kind": "default"} or target == {"kind": "personal"}
                or target == {"kind": "shared"} or target == {"kind": "public"}
                or (set(target) == {"kind", "id"} and target["kind"] == "compartment"
                    and isinstance(target["id"], str) and 0 < len(target["id"]) <= 128)
                or (set(target) == {"kind", "id"} and target["kind"] in ("project", "group")
                    and isinstance(target["id"], str) and _ACCOUNT_ID.fullmatch(target["id"])))):
            raise Refusal("content_invalid")
        basis = r.get("basis", [])
        if not isinstance(basis, list) or len(basis) > MAX_BASIS:
            raise Refusal("content_invalid")
        for item in basis:
            if not isinstance(item, dict) or set(item) not in ({"ref", "compartment"}, {"source", "compartment"}):
                raise Refusal("content_invalid")
            if not all(isinstance(v, str) and 0 < len(v) <= 512 for v in item.values()):
                raise Refusal("content_invalid")
        rev = r.get("revision_of")
        expected = r.get("expected_revision")
        if rev is None:
            if expected != "absent":
                raise Refusal("content_invalid")
        else:
            if (not isinstance(rev, dict) or set(rev) != {"ref", "compartment"}
                    or not all(isinstance(v, str) and 0 < len(v) <= 512 for v in rev.values())):
                raise Refusal("content_invalid")
            if not (isinstance(expected, str) and _HEX64.fullmatch(expected)):
                raise Refusal("content_invalid")
        retire = r.get("retire", False)
        if type(retire) is not bool or (retire and rev is None):
            raise Refusal("content_invalid")
        nonce = r.get("nonce")
        if nonce is not None and (not isinstance(nonce, str) or not 1 <= len(nonce) <= MAX_NONCE
                                  or any(ord(c) < 0x21 or ord(c) > 0x7e for c in nonce)):
            raise Refusal("content_invalid")
        links_in = r.get("links", [])
        if not isinstance(links_in, list) or len(links_in) > MAX_LINKS:
            raise Refusal("content_invalid")
        by_handle = {}
        for item in links_in:
            if not isinstance(item, dict) or set(item) != {"handle_sha256", "ref", "compartment"}:
                raise Refusal("content_invalid")
            h_sha, ref_val, comp_val = item["handle_sha256"], item["ref"], item["compartment"]
            if (not isinstance(h_sha, str) or not _HEX64.fullmatch(h_sha)
                    or not isinstance(ref_val, str) or not 0 < len(ref_val) <= 512
                    or not isinstance(comp_val, str) or not 0 < len(comp_val) <= 512):
                raise Refusal("content_invalid")
            if h_sha in by_handle and by_handle[h_sha] != (ref_val, comp_val):
                raise Refusal("content_invalid")
            by_handle[h_sha] = (ref_val, comp_val)
        # C.2: content must not begin with a frontmatter block (KF renders the whole note itself).
        if _opens_with_frontmatter(content):
            raise Refusal("content_invalid")
        # A pre-D-2 core's content is relayed as it always was: governed links are parsed only for a D-2 core.
        tokenized, parsed_links = self._parse_links(content, by_handle) if d2 else (content, [])
        # C.11: the pre-scan, over the title and the tokenized content (never over the rendered stamps).
        if secret_suspect(title) or secret_suspect(tokenized):
            raise Refusal("content_secret_suspect")
        return title, content, tokenized, note_type, tags, target, basis, rev, expected, retire, parsed_links, nonce

    @staticmethod
    def _parse_links(content, by_handle):
        """Parse governed links in `content` (§3), replace each target spec with an opaque `rb:link/<32 hex>` token,
        and refuse malformed/bare `rh-handle:` or `rb:link/` occurrences (`N-R2-1`)."""
        if "rb:link/" in content:
            raise Refusal("content_invalid")
        parsed = []

        def _replace(match):
            raw_anchor, spec = match.group(1), match.group(2)
            anchor = _UNESCAPE_ANCHOR.sub(r"\1", raw_anchor)
            if not 1 <= len(anchor) <= MAX_ANCHOR:
                raise Refusal("content_invalid")
            token = "rb:link/" + secrets.token_hex(16)
            if spec.startswith("rh-handle:"):
                handle = spec[len("rh-handle:"):]
                if not handle:
                    raise Refusal("content_invalid")
                h_sha = hashlib.sha256(handle.encode("utf-8")).hexdigest()
                if h_sha not in by_handle:
                    raise Refusal("content_invalid")
                ref_val, comp_val = by_handle[h_sha]
                parsed.append({"token": token, "kind": "note", "handle_sha256": h_sha, "ref": ref_val,
                               "target": ref_val, "compartment": comp_val, "cited_revision": None,
                               "anchor_text": anchor})
            elif spec.startswith("relayhall:report/"):
                rest = spec[len("relayhall:report/"):]
                target_id, sep, rev_part = rest.partition("@")
                if not _ACCOUNT_ID.fullmatch(target_id):
                    raise Refusal("content_invalid")
                if not sep or not rev_part:
                    raise Refusal("link_revision_required")
                if not _HEX64.fullmatch(rev_part):
                    raise Refusal("link_revision_invalid")
                parsed.append({"token": token, "kind": "report", "target": target_id, "cited_revision": rev_part,
                               "anchor_text": anchor})
            elif spec.startswith("relayhall:task/"):
                rest = spec[len("relayhall:task/"):]
                target_id, sep, rev_part = rest.partition("@")
                if not _ACCOUNT_ID.fullmatch(target_id):
                    raise Refusal("content_invalid")
                if not sep or not rev_part or rev_part == "stream:":
                    raise Refusal("link_revision_required")
                if not rev_part.startswith("stream:") or not _ACCOUNT_ID.fullmatch(rev_part[7:]):
                    raise Refusal("link_revision_invalid")
                parsed.append({"token": token, "kind": "task", "target": target_id, "cited_revision": rev_part[7:],
                               "anchor_text": anchor})
            elif spec.startswith("sha256:"):
                digest_hex = spec[len("sha256:"):]
                if not _HEX64.fullmatch(digest_hex):
                    raise Refusal("content_invalid")
                parsed.append({"token": token, "kind": "attachment", "target": digest_hex, "cited_revision": None,
                               "anchor_text": anchor})
            else:
                raise Refusal("content_invalid")
            return f"[{raw_anchor}]({token})"

        tokenized = _GOV_LINK.sub(_replace, content)
        if len(parsed) > MAX_LINKS or "rh-handle:" in tokenized:
            raise Refusal("content_invalid")
        if set(by_handle) != {lk["handle_sha256"] for lk in parsed if lk["kind"] == "note"}:
            raise Refusal("content_invalid")
        return tokenized, parsed

    # --------------------------------------------------------------------- compartments (C.4, C.5)
    def _control_conn(self):
        if hasattr(self.control, "connect") and not getattr(self.control, "is_pg_authority", False):
            return self.control.connect()
        import contextlib  # noqa: PLC0415
        return contextlib.nullcontext(None)

    def _compartment(self, c, cid):
        if c is None:
            return self.control.compartment(cid)
        return c.execute("SELECT id,kind,stable_id,label,state FROM compartments WHERE id=?", (cid,)).fetchone()

    def _by_stable(self, c, kind, stable_id):
        if c is None:
            return self.control.by_stable(kind, stable_id)
        return c.execute("SELECT id,kind,stable_id,label,state FROM compartments WHERE deployment=? AND kind=? "
                         "AND stable_id=? AND state='active'", (self.deployment, kind, stable_id)).fetchone()

    def _identity_for(self, account):
        if self.native is not None:
            # The native store keeps every account's personal compartment itself: no Knowledge Fabric actor or path.
            return (account, "native", None)
        return next((e for e in self.identity.entries if e[0] == account), None)

    def _relay_cid(self, c, head):
        """The relay-side compartment id of a native head's store compartment (by kind and stable id), or None."""
        if head["compartment_state"] != "active":
            return None
        if head["compartment_kind"] == "base":
            if head["compartment_stable_id"] in SHARED_STABLES:
                return self.shared_cid
            if head["compartment_stable_id"] in PUBLIC_STABLES:
                return self.public_cid
            return None
        row = self._by_stable(c, head["compartment_kind"], head["compartment_stable_id"])
        return row[0] if row else None

    def _native_head(self, ref):
        try:
            return self.native.note_head(ref)
        except (StoreUnavailable, TimeoutError):
            raise Refusal("unavailable", reason="store_unavailable") from None

    def _native_stored(self, rev, scope, account, expected):
        """C.5 revision_of on the native target: the stored note, read through the read login, in the declared
        compartment, under the caller's CURRENT scope. Parity rows not_found / cas_conflict -> revision_conflict,
        scope_denied -> target_not_writable; a reference an erasure was ever opened for is never written again."""
        ref = rev["ref"]
        if not is_note_ref(ref):
            raise Refusal("target_not_writable")
        head = self._native_head(ref)
        if head is None:
            raise Refusal("revision_conflict")
        if head["erasure_requested"]:
            raise Refusal("target_not_writable")
        with self._control_conn() as c:
            cid = self._relay_cid(c, head)
            target = self._as_target(self._compartment(c, cid), account) if cid == rev["compartment"] else None
        if target is None or not admits(scope, _OwnerOnly((cid,), target.kind == "personal")):
            raise Refusal("target_not_writable")
        raw = self.native.blob(head["content_sha256"])
        if raw is None:
            raise Refusal("unavailable", reason="store_unavailable")
        return target, head, raw

    def _as_target(self, row, account):
        # A1 + K2: the base compartments that can be targets are shared and public; whether the caller may write
        # them is the W check that follows (one code, target_not_writable, for every other base compartment and caller).
        if self.legacy is not None and row is not None and row[0] == self.shared_cid:
            raise Refusal("target_not_writable")   # slice M: the shared area is retired
        if row is not None and row[4] == "active" and row[1] == "base" and row[0] in (self.shared_cid, self.public_cid):
            prefix = PUBLIC_ROOT if (row[0] == self.public_cid or row[2] in PUBLIC_STABLES) else SHARED_ROOT
            return Target(row[0], "base", row[3] or "", row[2], None, prefix)
        if row is None or row[4] != "active" or row[1] not in ("personal", "project", "group"):
            raise Refusal("target_not_writable")
        if row[1] == "personal":
            if row[2] != account:       # C.5: another account's personal compartment, mapped or not (no existence oracle)
                raise Refusal("target_not_writable")
            entry = self._identity_for(row[2])
            if entry is None:           # only the caller's own personal compartment answers no_private_scope
                raise Refusal("no_private_scope")
            return Target(row[0], "personal", row[3] or "", row[2], entry[1], entry[2])
        return Target(row[0], row[1], row[3] or "", row[2], None, None)

    def _resolve_target(self, target, claims, account):
        with self._control_conn() as c:
            kind = (target or {"kind": "default"})["kind"]
            if kind == "default" and "prj" in claims:
                row = self._by_stable(c, "project", claims["prj"])
            elif kind in ("default", "personal"):
                if self._identity_for(account) is None:
                    raise Refusal("no_private_scope")
                row = self._by_stable(c, "personal", account)
            elif kind == "shared":
                # KF-CUT-T: the row {"kind":"compartment","id":<kf:shared id>} reads. Whether the caller may write it is
                # the W check that follows (the shared-area writer list); in task context the dedicated guard refuses it.
                row = self._compartment(c, self.shared_cid)
            elif kind == "public":
                # K2: the public base compartment. Active and readable -> in W only for a listed writer (the
                # shared_writers list); in task context the dedicated guard refuses it.
                row = self._compartment(c, self.public_cid)
            elif kind == "project":
                # KF-CUT-T: the active compartment of exactly the named project. An unknown or archived project has no
                # active row, so it is the same target_not_writable as an ungranted one (no existence oracle).
                row = self._by_stable(c, "project", target["id"])
            elif kind == "group":
                # K2: the active compartment of the named group space. An unknown, unenabled or archived group space
                # has no active row, so it is the same target_not_writable as an ungranted one (no existence oracle).
                row = self._by_stable(c, "group", target["id"])
            else:
                row = self._compartment(c, target["id"])
            return self._as_target(row, account)

    def _stored_note(self, rev, scope, account, deadline):
        """C.5 revision_of: the stored note, read under the caller's CURRENT scope (another account's
        private note is refused by the driver before any broker read), in the declared compartment."""
        path = ref_path(rev["ref"])
        if path is None:
            raise Refusal("target_not_writable")
        try:
            item = self.driver.hydrate(rev["ref"], scope, deadline)
        except Denied:
            raise Refusal("target_not_writable") from None
        except (StoreUnavailable, TimeoutError):
            raise Refusal("unavailable", reason="store_unavailable") from None
        row = (item["compartment"],)
        if item["compartment"] != rev["compartment"] or not admits(scope, _OwnerOnly(row, item["owner_only"])):
            raise Refusal("target_not_writable")
        if self.legacy is not None and self.driver.legacy_note(path, _front_matter(path, item["data"])):
            raise Refusal("target_not_writable")   # slice M: an old-area note is the owner's to read, never revised
        with self._control_conn() as c:
            target = self._as_target(self._compartment(c, item["compartment"]), account)
        if target.kind == "base" and not (
            in_public_root(path) if target.stable_id in PUBLIC_STABLES else in_shared_root(path)
        ):
            raise Refusal("target_not_writable")          # A1 / K2 (C.3): never a note in a shared/public sub-folder
        return target, path, item["data"]

    # -------------------------------------------------------------------------------- audience (C.6)
    def _readers(self, c, cid):
        """A_RH(c) over grant subjects (N7): personal -> {owner}; project/group -> its read-grant subjects;
        base -> None (every admitted principal). A missing or inactive compartment reads to nobody."""
        if c is None:
            return self.control.readers(cid) if cid else (frozenset(), "private")
        row = self._compartment(c, cid) if cid else None
        if row is None or row[4] != "active":
            return frozenset(), "private"
        if row[1] == "personal":
            return frozenset({("user", row[2])}), "private"
        if row[1] in ("project", "group"):
            return frozenset(c.execute("SELECT type,subject FROM grants WHERE compartment=? AND operation='read'",
                                       (cid,)).fetchall()), "base"
        return None, "base"

    def _basis(self, items, scope, deadline):
        """Declared basis items of this source resolve to compartments under the caller's CURRENT read scope
        (an item the caller can no longer read -> basis_unreadable); items of another source are unresolved."""
        out = []
        self.service._hydration.deadline = deadline
        try:
            for item in items:
                if "source" in item:
                    out.append(None)
                    continue
                if self.native is not None and is_note_ref(item["ref"]):
                    out.append(self._native_basis(item, scope))
                    continue
                try:
                    row, _data = self.service._row(item["ref"], scope, ALL_KINDS)
                except Denied:
                    raise Refusal("basis_unreadable") from None
                except (StoreUnavailable, TimeoutError):
                    raise Refusal("unavailable", reason="store_unavailable") from None
                if row[0] != item["compartment"] or not admits(scope, row):
                    raise Refusal("basis_unreadable")
                out.append(row[0])
        finally:
            self.service._hydration.deadline = None
        return out

    def _native_basis(self, item, scope):
        """A declared basis item that is a native note: its head's compartment, read through the read login, must be
        the declared one and readable under the caller's CURRENT scope; a retired or erased note is unreadable."""
        head = self._native_head(item["ref"])
        if head is None or head["tombstoned"] or head["erasure_requested"]:
            raise Refusal("basis_unreadable")
        with self._control_conn() as c:
            cid = self._relay_cid(c, head)
            row = self._compartment(c, cid) if cid else None
        if cid is None or cid != item["compartment"] or row is None:
            raise Refusal("basis_unreadable")
        if not admits(scope, _OwnerOnly((cid,), row[1] == "personal")):
            raise Refusal("basis_unreadable")
        return cid

    def _native_note_link(self, item, scope):
        """A note link (`rh-handle:` unsealed by the core) resolved like a native basis item: readable, live, in the
        declared compartment under the caller's CURRENT scope; else link_not_readable (absent and unreadable concealed)."""
        if not is_note_ref(item["ref"]):
            raise Refusal("link_not_readable")
        head = self._native_head(item["ref"])
        if not head or head["tombstoned"] or head["erasure_requested"]:
            raise Refusal("link_not_readable")
        with self._control_conn() as c:
            cid = self._relay_cid(c, head)
            row = self._compartment(c, cid) if cid else None
        if not cid or row is None or cid != item["compartment"]:
            raise Refusal("link_not_readable")
        if not admits(scope, _OwnerOnly((cid,), row[1] == "personal")):
            raise Refusal("link_not_readable")
        return cid, (row[3] or "")[:128], str(head["publication_version"])

    @staticmethod
    def _basis_kind(task_project, target, W):
        """Amendment E854 + K2: the implicit basis kind of a write, decided ONCE at propose and stored with the proposal.
        Task context (`prj`) -> `task`, whatever the target; no task context and a target of kind project that is
        already in W(account) -> `project_write`; no task context and a target of kind group in W(account) ->
        `group_write`; public base compartment without task context -> `public_write`; kf:shared without task context ->
        `shared` (A1, D-A2); otherwise -> `personal`. `default` never resolves to a project or group without task context
        (_resolve_target), so a project or group is never chosen for the caller: it must be named (or be the stored note's
        own compartment for an update or retire)."""
        if task_project:
            return "task"
        if target.kind == "project" and target.cid in W:
            return "project_write"
        if target.kind == "group" and target.cid in W:
            return "group_write"
        if target.kind == "base":
            return "public_write" if target.stable_id in PUBLIC_STABLES else "shared"
        return "personal"

    @staticmethod
    def _document_basis_kind(task_project, task_context, target):
        """The document door keeps its own basis rule (unchanged by E854): `task_project` is the project whose
        compartment it takes as the implicit basis. This only names that basis for the answer and the ledger: a
        project basis without task context that is the document's own project compartment is `project_write`; every
        other project basis is `task`. Either way the implicit compartment is exactly the one the door used before."""
        if task_project:
            if not task_context and target.kind == "project" and task_project == target.stable_id:
                return "project_write"
            return "task"
        if target.kind == "group":
            return "group_write"
        if target.kind == "base":
            return "public_write" if target.stable_id in PUBLIC_STABLES else "shared"
        return "personal"

    def _audience(self, target, basis_kind, task_project, account, groups, resolved, W, writers=frozenset(), link_cids=(),
                  retire=False, *, native_text=None):
        """-> (ok_kf, ok_rh, audience object, digest inputs). Implicit basis by the basis kind (E854 + K2): `task` -> the
        task's project compartment, `project_write` -> the target project compartment while it is in W(account),
        `group_write` -> the target group compartment while it is in W(account), `shared` -> kf:shared itself,
        `public_write` -> the public base compartment itself, `personal` -> the caller's personal compartment. The kind is
        re-checked here on every verb and never re-inferred: a kind whose condition no longer holds is refused, never
        re-based on another kind. Declared: `resolved` (None = unresolved). `writers` is the shared-area writer list that
        decided this verb's authority (preview text only)."""
        with self._control_conn() as c:
            if basis_kind == "task" and task_project:
                implicit = self._by_stable(c, "project", task_project)
            elif basis_kind == "project_write" and target.kind == "project" and target.cid in W:
                # E854: no task context and a named project the caller already writes: that project is the basis.
                implicit = self._compartment(c, target.cid)
            elif basis_kind == "group_write" and target.kind == "group" and target.cid in W:
                # K2: no task context and a named group the caller already writes: that group is the basis.
                implicit = self._compartment(c, target.cid)
            elif basis_kind == "shared" and target.kind == "base" and target.stable_id in SHARED_STABLES:
                # A1 (D-A2): naming kf:shared without task context is the explicit act; its implicit basis is
                # the shared compartment itself. The declared basis still binds (INTERSECTION below).
                implicit = self._compartment(c, target.cid)
            elif basis_kind == "public_write" and target.kind == "base" and target.stable_id in PUBLIC_STABLES:
                # K2: naming the public area without task context is the explicit act; its implicit basis is
                # the public compartment itself. The declared basis still binds (INTERSECTION below).
                implicit = self._compartment(c, target.cid)
            elif basis_kind == "personal":
                implicit = self._by_stable(c, "personal", account)
            else:
                raise Refusal("target_not_writable")
            implicit_cid = implicit[0] if implicit else None
            basis = [self._readers(c, implicit_cid)]
            for cid in resolved:
                # an unresolved item (another source): the only sound bound is the caller itself
                basis.append(self._readers(c, cid) if cid else (frozenset({("user", account)}), "private"))
            for cid in link_cids:
                basis.append(self._readers(c, cid))
            target_rh, target_kf = self._readers(c, target.cid)
            users = sorted(s for t, s in (target_rh or ()) if t == "user")
            # reader labels are the snapshot's own account labels (the personal compartments' labels, C.7)
            if c is None:
                accounts = self.control.personal_labels(None if target_rh is None else users)
            elif target_rh is None:
                # A1 (C.4): a base target reads to every admitted principal: every active account's label
                accounts = sorted((r[0] or "")[:128] for r in c.execute(
                    "SELECT label FROM compartments WHERE kind='personal' AND deployment=? AND state='active'",
                    (self.deployment,)).fetchall())
            else:
                accounts = sorted((r[0] or "")[:128] for r in c.execute(
                    "SELECT label FROM compartments WHERE kind='personal' AND deployment=? AND stable_id IN (" +
                    (",".join("?" for _ in users) or "NULL") + ")", [self.deployment, *users]).fetchall())
        # Knowledge Fabric plane: A_KF(target) within every basis item's A_KF (PRIV < BASE).
        ok_kf = all(KF_LEVEL[target_kf] <= KF_LEVEL[kf] for _rh, kf in basis)
        # RelayHall plane: A_RH(target) within every basis item's A_RH, over grant subjects; the caller is
        # covered by a group grant bound to one of its own grp claims (N7); everything else is strict.
        ok_rh = all(self._covered(target_rh, rh, account, groups) for rh, _kf in basis)
        use_native_text = (self.native is not None) if native_text is None else bool(native_text)
        kf_class = "private:" + target.actor if target.kind == "personal" else "base"
        readers = "*" if target_rh is None else sorted(f"{t}:{s}" for t, s in target_rh)
        audience = {
            "rule": "intersection",
            "relayhall": {"compartment": {"id": target.cid, "label": target.label[:128], "kind": target.kind},
                          "readers": {"accounts": accounts,
                                      "groups": sum(1 for t, _s in (target_rh or ()) if t == "group")},
                          "owner_only": target.kind == "personal"},
            "knowledge_fabric": {"class": kf_class, "sentence": (NATIVE_SENTENCE if use_native_text else KF_SENTENCE)[
                "private" if target.kind == "personal" else "base"]},
            "basis": {"kind": basis_kind, "implicit": (implicit[3] or "")[:128] if implicit else None, "declared": len(resolved),
                      "resolved": sum(1 for x in resolved if x), "unresolved": sum(1 for x in resolved if not x)},
            "writers": NATIVE_WRITERS if use_native_text else WRITERS,
        }
        if target.kind == "base":
            listed = shared_writer_list(writers)
            if target.stable_id in PUBLIC_STABLES:
                audience = {"statement": PUBLIC_STATEMENT.format(writers=listed), **audience,
                            "writers": PUBLIC_WRITERS.format(writers=listed)}
            else:
                # E260(2): the plain sentence opens the block; the writers line names the approved list.
                audience = {"statement": SHARED_STATEMENT.format(writers=listed), **audience,
                            "writers": SHARED_WRITERS.format(writers=listed)}
        if retire:
            audience["retire"] = RETIRE_EFFECT
        return ok_kf, ok_rh, audience, (readers, kf_class)

    @staticmethod
    def _covered(target_rh, basis_rh, account, groups):
        if basis_rh is None:                  # a base compartment: every admitted principal reads it
            return True
        if target_rh is None:                 # a base target is broader than any non-base basis
            return False
        for subject in target_rh:
            if subject in basis_rh:
                continue
            if subject == ("user", account) and any(("group", g) in basis_rh for g in groups):
                continue
            return False
        return True

    def _check_rule(self, target, basis_kind, task_project, account, groups, resolved, W, writers=frozenset(), link_cids=(),
                    retire=False, *, native_text=None):
        ok_kf, ok_rh, audience, digest_inputs = self._audience(target, basis_kind, task_project, account, groups, resolved,
                                                               W, writers, link_cids, retire, native_text=native_text)
        if not ok_kf:
            raise Refusal("audience_exceeds_basis")
        if not ok_rh:
            raise Refusal("audience_exceeds_basis")
        return audience, digest_inputs

    @staticmethod
    def digest(proposal_id, content_sha256, target_cid, expected_revision, readers, kf_class, links=None):
        """preview_digest (C.2): sha256 over the canonical JSON of the proposal's content, target, expected
        revision and resolved audience (plus the canonical list of `(link token, target ref sha256, cited version)`
        when the proposal carries links, §3). No generation and no acl_version (F11)."""
        body = {"proposal_id": proposal_id, "content_sha256": content_sha256, "target_compartment_id": target_cid,
                "expected_revision": expected_revision, "relayhall_readers": readers,
                "knowledge_fabric_class": kf_class}
        if links:
            body["links"] = [[tok, t_sha, rev] for tok, t_sha, rev in links]
        return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    # ------------------------------------------------------------------------- Knowledge Fabric (C.9)
    def _credential(self):
        try:
            with open(self.credential_file, "rb") as handle:
                raw = handle.read(4097)
        except OSError:
            raise StoreUnavailable() from None
        value = raw.strip()
        if not value or len(raw) > 4096 or any(b < 0x21 or b > 0x7e for b in value):
            raise StoreUnavailable()
        return value.decode("ascii")

    def _http(self, target, body, headers, timeout):
        request = urllib.request.Request(self.broker_url + target, data=json.dumps(body).encode(), method="POST",
                                         headers={"Accept": "application/json", "Content-Type": "application/json",
                                                  "X-KF-Credential": self._credential(), **headers})
        try:
            with _OPENER.open(request, timeout=max(0.001, timeout)) as response:
                status, raw = response.status, response.read(1024 * 1024 + 1)
        except urllib.error.HTTPError as error:
            status, raw = error.code, error.read(65537)
            error.close()
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError, TimeoutError, socket.timeout):
            raise StoreUnavailable() from None
        finally:
            request = None
        try:
            return status, json.loads(raw) if raw else None
        except ValueError:
            return status, None

    def _kf(self, target, body, headers, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Refusal("unavailable", reason="store_unavailable")
        try:
            status, data = self._transport(target, body, headers, min(self.kf_timeout, remaining))
        except (StoreUnavailable, TimeoutError):
            raise Refusal("unavailable", reason="store_unavailable") from None
        return status, data

    @staticmethod
    def _kf_code(data):
        detail = data.get("detail") if isinstance(data, dict) else None
        code = detail.get("code") if isinstance(detail, dict) else None
        return code if code in KF_KNOWN else "unexpected"

    def _kf_refusal(self, status, data, table):
        code = self._kf_code(data)
        mapped = table.get(code)
        if mapped is None:
            mapped = "unavailable" if status in (401, 502, 503, 504) or status >= 500 else "internal_error"
        return Refusal(mapped, reason=mapped, kf_code=code)

    def _relay_headers(self, account, decision_id, target=None, task=None):
        h = {"X-KF-Relay-Account": account, "X-KF-Relay-Decision": decision_id}
        if target is not None:
            if target.kind == "personal":
                h["X-KF-Relay-Actor"] = target.actor
            elif target.kind == "base":
                h["X-KF-Relay-Area"] = "public" if target.stable_id in PUBLIC_STABLES else "shared"
            elif target.kind == "group":
                h["X-KF-Relay-Group"] = target.stable_id
            else:
                h["X-KF-Relay-Project"] = target.stable_id
        if task:
            h["X-KF-Task-Id"] = task
        return h

    def _check_render(self, rendered, path, target, account, task, update_path=None):
        """C.7 defence in depth: the bytes the broker rendered carry exactly the C.10 stamps, at a path in the
        target's directory. Anything else is internal_error and no proposal is kept."""
        if not isinstance(rendered, str) or not isinstance(path, str) or ref_path(note_ref(path)) != path:
            return False
        if not self._stamps_ok(rendered, target, account, task, authority="agent-derived", retire=False):
            return False
        if update_path is not None:
            return path == update_path
        if target.kind == "base":
            if target.stable_id in PUBLIC_STABLES:
                return in_public_root(path) and not excluded(path)
            return in_shared_root(path) and not excluded(path)     # A1 (C.3): the shared root, never a sub-folder
        if target.kind == "group":
            return path.startswith("knowledge/groups/") and path.count("/") == 3 and not excluded(path)
        prefix = target.prefix if target.kind == "personal" else "knowledge/projects/"
        return path.startswith(prefix) and path.count("/") == (prefix.count("/") if target.kind == "personal" else 3)

    @staticmethod
    def _stamps_ok(rendered, target, account, task, authority=None, retire=None):
        """The C.10 stamps, exactly: both targets' rendered bytes pass this before any proposal is kept."""
        lines = _fm_lines(rendered.encode("utf-8"))
        if lines is None:
            return False
        if target.kind == "base":
            vis = "public" if target.stable_id in PUBLIC_STABLES else "shared"
        else:
            vis = {"personal": "private", "group": "group"}.get(target.kind, "project")
        want = {"captured-by": [f"captured-by: relaybrain/{account}"],
                "owner": [f"owner: {account}"],
                "relayhall_project": [f"relayhall_project: {target.stable_id}"] if target.kind == "project" else [],
                "group": [f"group: {target.stable_id}"] if target.kind in ("project", "group") else [],
                "relayhall-task-id": [f"relayhall-task-id: {json.dumps(task)}"] if task else [],
                "visibility": ["visibility: " + vis],
                "ai-first": ["ai-first: true"],
                "clawboard-task-id": [], "relayhall-project-id": []}
        if authority is not None:
            want["authority"] = [f"authority: {authority}"]
        elif [ln for ln in lines if ln.split(":", 1)[0].strip() == "authority"] not in (
                ["authority: agent-derived"], ["authority: human-authored"]):
            return False
        if retire is not None:
            want["tombstoned"] = ["tombstoned: true"] if retire else []
        elif [ln for ln in lines if ln.split(":", 1)[0].strip() == "tombstoned"] not in ([], ["tombstoned: true"]):
            return False
        for key, expected in want.items():
            if [ln for ln in lines if ln.split(":", 1)[0].strip() == key] != expected:
                return False
        return True

    @staticmethod
    def _native_stamps_ok(rendered, authority, retire):
        lines = _fm_lines(rendered.encode("utf-8"))
        if lines is None:
            return False
        if [ln for ln in lines if ln.split(":", 1)[0].strip() == "authority"] != [f"authority: {authority}"]:
            return False
        if [ln for ln in lines if ln.split(":", 1)[0].strip() == "tombstoned"] != (["tombstoned: true"] if retire else []):
            return False
        return True

    # ------------------------------------------------------------------------------------- propose
    def _propose(self, r, claims, ev, deadline):
        if r.get("kind") == "document" or claims.get("knd") == "document":
            return self._propose_document_json(r, claims, ev, deadline)
        title, content, tokenized, note_type, tags, target_req, basis_items, rev, expected, retire, parsed_links, nonce = (
            self._validate_propose(r, d2=self.speaks_d2(claims)))
        W, scope, account, groups, writers = self._authority(claims, ev)
        if self.native is None and (retire or parsed_links):
            raise Refusal("unsupported_on_target")
        update_path = stored_raw = head = None
        if rev is not None and self.native is not None:
            target, head, stored_raw = self._native_stored(rev, scope, account, expected)
            update_path = rev["ref"]
            if target_req is not None and self._resolve_target(target_req, claims, account).cid != target.cid:
                raise Refusal("target_not_writable")      # N14: an update's target is its stored compartment
        elif rev is not None:
            target, update_path, stored_raw = self._stored_note(rev, scope, account, deadline)
            if target_req is not None and self._resolve_target(target_req, claims, account).cid != target.cid:
                raise Refusal("target_not_writable")      # N14: an update's target is its stored compartment
        else:
            target = self._resolve_target(target_req, claims, account)
        if target.cid not in W:                           # C.5: one code for every target outside W(account)
            raise Refusal("target_not_writable")
        ev["target_compartment"] = target.cid
        if claims.get("tsk") is not None and target.kind == "base":
            raise Refusal("task_context_shared_target_forbidden")
        if stored_raw is not None and f"captured-by: relaybrain/{account}" not in (_fm_lines(stored_raw) or []):
            raise Refusal("not_own_note")                 # the per-account own-note rule, before any KF call
        if head is not None:
            if head["owner_account"] != account:          # parity not_own_note: the note row's owner
                raise Refusal("not_own_note")
            if head["content_sha256"] != expected:        # parity cas_conflict, at propose (again at commit)
                raise Refusal("revision_conflict")
        resolved = self._basis(basis_items, scope, deadline)
        link_cids = []
        if self.native is not None:
            for lk in parsed_links:
                if lk["kind"] == "note":
                    cid, label, ver = self._native_note_link(lk, scope)
                    lk["target"], lk["compartment_id"], lk["compartment_label"], lk["cited_revision"] = lk["ref"], cid, label, ver
                    link_cids.append(cid)
        task_project = claims.get("prj")
        # E854: decided after the target and W checks above, so audience_exceeds_basis is only ever reached for a
        # target the caller can already write (no existence oracle), and stored with the proposal below.
        basis_kind = self._basis_kind(task_project, target, W)
        ev["basis"] = basis_kind
        audience, (readers, kf_class) = self._check_rule(target, basis_kind, task_project, account, groups, resolved, W,
                                                         writers, link_cids, retire)
        now = int(time.time())
        req_fp = None
        if nonce is not None:
            req_fp = hashlib.sha256(json.dumps({
                "title": title, "content": content, "note_type": note_type, "tags": tags, "target": target.cid,
                "basis": basis_items, "rev": rev, "expected": expected, "retire": retire,
                "links": r.get("links", []), "via": claims.get("via") == "session"},
                sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            reused = self._reuse_nonce(account, claims, nonce, req_fp, ev, deadline, now)
            if reused is not None:
                return reused
        mine, total = self.state.open_counts(account, now)
        if mine >= self.open_per_account:
            raise Refusal("daily_cap", reason="open_ceiling")
        if total >= self.open_total:
            raise Refusal("unavailable", reason="open_ceiling")
        task = claims.get("tsk")
        if update_path is None and excluded(capture_stem(title)):
            # dd59ef60: a title the broker would slug to a curator navigation name is refused BEFORE the broker is
            # asked for a preview, so no broker preview is left behind that the open ceilings above do not count
            # (the broker's per-credential preview cap is shared by every account). The rendered-path check below
            # stays as the defence for a broker whose slug differs.
            raise Refusal("reserved_name")
        if self.native is not None:
            return self._propose_native(claims, ev, title, tokenized, note_type, tags, target, account, task, task_project,
                                        rev, expected, head, stored_raw, basis_items, audience, readers, kf_class, now,
                                        retire=retire, parsed_links=parsed_links, nonce=nonce, req_fp=req_fp,
                                        basis_kind=basis_kind)
        headers = self._relay_headers(account, ev["decision_id"], target, task)
        if update_path is None:
            if target.kind == "base":
                t_scope = "public" if target.stable_id in PUBLIC_STABLES else "shared"
            else:
                t_scope = {"personal": "private", "group": "group"}.get(target.kind, "project")
            status, data = self._kf("/v1/capture/preview", {
                "title": title, "content": content, "note_type": note_type, "tags": tags,
                "target_scope": t_scope}, headers, deadline)
        else:
            status, data = self._kf("/v1/update/preview", {
                "path": update_path, "new_content": content, "expected_sha256": expected,
                "title": title, "note_type": note_type, "tags": tags}, headers, deadline)
        if status != 200 or not isinstance(data, dict):
            raise self._kf_refusal(status, data, KF_PREVIEW_CODES)
        rendered, path, kf_preview = data.get("rendered"), data.get("path"), data.get("preview_id")
        if isinstance(path, str) and excluded(path):
            # A1 (C.3, C.6): a curator navigation name (moc-*, hub-*) is never written, in any compartment. Search never
            # serves such a note and, with the vault notes door on, get serves it read-only to a full reader of it only
            # (drivers/vault_notes.py); a write through this door would only fight the curator that owns these notes.
            raise Refusal("reserved_name")
        if not isinstance(kf_preview, str) or not self._check_render(rendered, path, target, account, task, update_path):
            raise Refusal("internal_error")
        raw = rendered.encode("utf-8")
        content_sha = hashlib.sha256(raw).hexdigest()
        proposal_id = str(uuid.uuid4())
        digest = self.digest(proposal_id, content_sha, target.cid, expected, readers, kf_class)
        generation = self._generation()
        expires = now + self.ttl
        stored_basis = json.dumps([{"source" if "source" in b else "ref": b.get("source") or b.get("ref"),
                                    "compartment": b["compartment"]} for b in basis_items], separators=(",", ":"))
        ev.update(proposal_id=proposal_id, audience_digest=digest, content_sha256=content_sha,
                  kf_path_sha256=hashlib.sha256(path.encode()).hexdigest())
        self.state.insert_proposal({
            "id": proposal_id, "sub": claims["sub"], "account": account, "op": "update" if update_path else "capture",
            "kf_preview_id": kf_preview, "kf_path": path, "kf_path_sha256": ev["kf_path_sha256"],
            "content_sha256": content_sha, "byte_length": len(raw), "target_cid": target.cid, "target_kind": target.kind,
            "actor": target.actor, "project": task_project, "task": task, "expected_revision": expected,
            "revision_of_ref": rev["ref"] if rev else None, "basis_json": stored_basis, "digest": digest,
            "generation": generation, "created": now, "expires": expires, "basis_kind": basis_kind},
            {**self._public(ev), "phase": "decision", "decision": "allow", "reason": "allowed"})
        ev["_logged"] = True
        with self._lock:
            self._purge(now)
            self._bytes[proposal_id] = (expires, raw)
            self._meta[proposal_id] = {"retire": False, "authority": "agent-derived", "links": []}
            if nonce is not None:
                self._nonces[(account, nonce)] = (expires, req_fp, proposal_id)
        return self._answer(proposal_id, digest, expires, raw, content_sha, target, audience, expected, generation)

    def _propose_native(self, claims, ev, title, content, note_type, tags, target, account, task, task_project, rev,
                        expected, head, stored_raw, basis_items, audience, readers, kf_class, now, *,
                        retire=False, parsed_links=(), nonce=None, req_fp=None, basis_kind):
        """N4: the native preview. The store renders nothing, so RelayBrain renders the note itself (RB-11 C.10, the
        same stamps the broker renders, checked by the same _stamps_ok); the ref is new_note_ref() for a capture
        (random, store-chosen) or the stored ref for an update; the store compartment is resolved now (parity
        project_unmapped)."""
        store_kind, stable = (target.kind, target.stable_id)
        try:
            store_cid = self.native.store_compartment(store_kind, stable)
        except (StoreUnavailable, TimeoutError):
            raise Refusal("unavailable", reason="store_unavailable") from None
        if store_cid is None:
            raise Refusal("target_not_writable")
        authority = "human-authored" if claims.get("via") == "session" else "agent-derived"
        rendered = governor_native.render(title=title, note_type=note_type, tags=tags, target=target, account=account,
                                          task=task, body=content, now=now,
                                          date=governor_native.stored_date(stored_raw) if stored_raw else None,
                                          authority=authority, retire=retire)
        if not self._native_stamps_ok(rendered, authority, retire):
            raise Refusal("internal_error")
        if not self._stamps_ok(rendered, target, account, task):
            raise Refusal("internal_error")
        raw = rendered.encode("utf-8")
        ref = rev["ref"] if rev is not None else new_note_ref()
        content_sha = hashlib.sha256(raw).hexdigest()
        proposal_id = str(uuid.uuid4())
        links_digest = [(lk["token"], hashlib.sha256(lk["target"].encode()).hexdigest(), lk["cited_revision"])
                        for lk in parsed_links]
        digest = self.digest(proposal_id, content_sha, target.cid, expected, readers, kf_class, links_digest)
        generation = self._generation()
        expires = now + self.ttl
        stored_basis = [{"source" if "source" in b else "ref": b.get("source") or b.get("ref"),
                         "compartment": b["compartment"]} for b in basis_items]
        if retire:
            stored_basis.append({"retire": True})
        for lk in parsed_links:
            stored_basis.append({"link_token": lk["token"], "link_kind": lk["kind"], "target": lk["target"],
                                 "compartment": lk.get("compartment"), "cited_revision": lk["cited_revision"]})
        ref_sha = hashlib.sha256(ref.encode()).hexdigest()
        ev.update(proposal_id=proposal_id, audience_digest=digest, content_sha256=content_sha, kf_path_sha256=ref_sha)
        self.state.insert_proposal({
            "id": proposal_id, "sub": claims["sub"], "account": account, "op": "update" if rev else "capture",
            "ref": ref, "ref_sha256": ref_sha, "content_sha256": content_sha, "byte_length": len(raw),
            "note_type": note_type, "title": title, "target_cid": target.cid, "target_kind": target.kind,
            "store_compartment": store_cid, "project": task_project,
            "task": task, "expected_revision": expected,
            "expected_version": int(head["publication_version"]) if head is not None else None,
            "revision_of_ref": rev["ref"] if rev else None, "basis_json": json.dumps(stored_basis, separators=(",", ":")),
            "digest": digest, "generation": generation, "created": now, "expires": expires, "basis_kind": basis_kind},
            {**self._public(ev), "phase": "decision", "decision": "allow", "reason": "allowed"})
        ev["_logged"] = True
        with self._lock:
            self._purge(now)
            self._bytes[proposal_id] = (expires, raw)
            self._meta[proposal_id] = {"retire": retire, "authority": authority, "links": list(parsed_links)}
            if nonce is not None:
                self._nonces[(account, nonce)] = (expires, req_fp, proposal_id)
        return self._answer(proposal_id, digest, expires, raw, content_sha, target, audience, expected, generation,
                            retire=retire, links=self._preview_links(parsed_links))

    def _reuse_nonce(self, account, claims, nonce, req_fp, ev, deadline, now):
        with self._lock:
            self._purge(now)
            entry = self._nonces.get((account, nonce))
            if entry is None:
                return None
            _exp, stored_fp, pid = entry
            cached = self._bytes.get(pid)
            meta = self._meta.get(pid)
        if stored_fp != req_fp:
            raise Refusal("content_invalid")
        if cached is None:
            return None
        p = self.state.load(pid)
        if p is None or p["status"] != "open" or p["expires"] <= now or p["sub"] != claims["sub"]:
            return None
        _W, _scope, _account, target, audience, digest = self._reresolve(p, claims, ev, deadline)
        self.state.set_digest(pid, digest, {**self._public(ev), "phase": "decision", "decision": "allow",
                                            "reason": "allowed"})
        ev["_logged"] = True
        links = self._preview_links(meta["links"]) if meta and meta.get("links") else None
        retire = bool(meta.get("retire")) if meta else self._proposal_retire(p)
        return self._answer(pid, digest, p["expires"], cached[1], p["content_sha256"], target, audience,
                            p["expected_revision"], self._generation(), retire=retire, links=links)

    @staticmethod
    def _preview_links(parsed_links):
        if not parsed_links:
            return None
        out = []
        for lk in parsed_links:
            item = {"token": lk["token"], "kind": lk["kind"], "status": "resolved",
                    "cited_revision": lk["cited_revision"], "anchor_text": lk["anchor_text"]}
            if lk["kind"] == "note" and "compartment_id" in lk:
                item["compartment"] = {"id": lk["compartment_id"], "label": lk.get("compartment_label", "")}
            out.append(item)
        return out

    def _proposal_retire(self, p):
        meta = self._meta.get(p["id"])
        if meta is not None:
            return bool(meta.get("retire"))
        return any(isinstance(b, dict) and b.get("retire") is True for b in json.loads(p.get("basis_json") or "[]"))

    @staticmethod
    def _public(ev):
        return {k: v for k, v in ev.items() if not k.startswith("_")}

    def _purge(self, now):
        for key in [k for k, (exp, _raw) in self._bytes.items() if exp <= now]:
            del self._bytes[key]
            self._meta.pop(key, None)
        for key in [k for k, (exp, _fp, pid) in self._nonces.items() if exp <= now or pid not in self._bytes]:
            del self._nonces[key]

    def _generation(self):
        with self._control_conn() as c:
            if c is None:
                return self.control.generation()
            if not c.execute("SELECT 1 FROM sqlite_master WHERE name='lifecycle'").fetchone():
                return None
            return c.execute("SELECT generation FROM lifecycle").fetchone()[0]

    @staticmethod
    def _answer(proposal_id, digest, expires, raw, content_sha, target, audience, expected, generation, *,
                retire=False, links=None):
        ans = {"protocol_version": PROTOCOL_VERSION, "status": "proposed", "proposal_id": proposal_id,
               "preview_digest": digest, "expires_at": _iso(expires),
               "content_base64": base64.b64encode(raw).decode(), "content_sha256": content_sha,
               "byte_length": len(raw),
               "target": {"compartment": {"id": target.cid, "label": target.label[:128], "kind": target.kind,
                                          "stable_id": target.stable_id if target.kind in ("group", "project") else None}},
               "resolved_target": _resolved_target_echo(target),
               "audience": audience, "expected_revision": expected, "snapshot": {"generation": generation}}
        if retire:
            ans["retire"] = True
        if links:
            ans["links"] = links
        return ans

    # --------------------------------------------------------------------------- preview and commit
    def _load(self, r, claims, keys):
        if set(r) - keys:
            raise Refusal("content_invalid")
        pid = r.get("proposal_id")
        if not isinstance(pid, str) or len(pid) > 64:
            raise Refusal("content_invalid")
        row = self.state.load(pid)
        # an unknown proposal and another caller's proposal give the same answer
        if row is None or row["sub"] != claims["sub"]:
            raise Refusal("proposal_expired")
        return row

    def _reresolve(self, p, claims, ev, deadline):
        """C.6/C.8: re-resolve the target, the basis, the links and the audience under the CURRENT snapshot. The
        implicit basis is the proposal's STORED kind (E854), re-checked here, never re-inferred from its project."""
        W, scope, account, groups, writers = self._authority(claims, ev)
        basis_kind = p.get("basis_kind")
        ev.update(proposal_id=p["id"], target_compartment=p["target_cid"], content_sha256=p["content_sha256"],
                  kf_path_sha256=p["kf_path_sha256"], basis=basis_kind if basis_kind in BASIS_KINDS else None)
        if basis_kind not in BASIS_KINDS or (basis_kind == "task") != bool(p["project"]):
            raise Refusal("internal_error")               # a stored basis that does not describe its row: fail closed
        if account != p["account"]:
            raise Refusal("proposal_expired")
        with self._control_conn() as c:
            target = self._as_target(self._compartment(c, p["target_cid"]), account)
        if target.cid not in W:
            raise Refusal("target_not_writable")
        if (claims.get("tsk") is not None or p.get("task") is not None) and target.kind == "base":
            raise Refusal("task_context_shared_target_forbidden")
        raw_items = json.loads(p["basis_json"])
        basis_entries = [{"source" if "source" in b else "ref": b.get("source") or b.get("ref"),
                          "compartment": b["compartment"]}
                         for b in raw_items if isinstance(b, dict) and ("ref" in b or "source" in b)]
        retire = any(isinstance(b, dict) and b.get("retire") is True for b in raw_items)
        link_entries = [b for b in raw_items if isinstance(b, dict) and "link_token" in b]
        resolved = self._basis(basis_entries, scope, deadline)
        link_cids = []
        links_digest = []
        meta = self._meta.get(p["id"])
        meta_by_tok = {lk["token"]: lk for lk in (meta.get("links") or ())} if meta else {}
        for lk in link_entries:
            tok, kind, target_ref, cited_rev = lk["link_token"], lk["link_kind"], lk["target"], lk["cited_revision"]
            if kind == "note" and self.native is not None:
                cid, label, ver = self._native_note_link({"ref": target_ref, "compartment": lk["compartment"]}, scope)
                cited_rev = ver
                link_cids.append(cid)
                if tok in meta_by_tok:
                    meta_by_tok[tok]["cited_revision"] = ver
                    meta_by_tok[tok]["compartment_id"] = cid
                    meta_by_tok[tok]["compartment_label"] = label
            links_digest.append((tok, hashlib.sha256(target_ref.encode()).hexdigest(), cited_rev))
        audience, (readers, kf_class) = self._check_rule(target, basis_kind, p["project"], account, groups, resolved, W,
                                                         writers, link_cids, retire)
        digest = self.digest(p["id"], p["content_sha256"], target.cid, p["expected_revision"], readers, kf_class,
                             links_digest)
        ev["audience_digest"] = digest
        return W, scope, account, target, audience, digest

    def _open(self, p):
        if p["status"] != "open" or p["expires"] <= int(time.time()):
            raise Refusal("proposal_expired")

    def _preview(self, r, claims, ev, deadline):
        if set(r) - {"protocol_version", "assertion", "proposal_id", "kind"}:
            raise Refusal("content_invalid")
        pid = r.get("proposal_id")
        if not isinstance(pid, str) or len(pid) > 64:
            raise Refusal("content_invalid")
        if self._is_document_proposal(pid, r, claims):
            return self._preview_document(pid, claims, ev, deadline)
        p = self._load(r, claims, {"protocol_version", "assertion", "proposal_id"})
        self._open(p)
        _W, _scope, _account, target, audience, digest = self._reresolve(p, claims, ev, deadline)
        with self._lock:
            self._purge(int(time.time()))
            cached = self._bytes.get(p["id"])
            meta = self._meta.get(p["id"])
        if cached is None:
            raise Refusal("proposal_expired")    # a restarted RelayBrain holds no bytes (C.1)
        self.state.set_digest(p["id"], digest, {**self._public(ev), "phase": "decision", "decision": "allow",
                                                "reason": "allowed"})
        ev["_logged"] = True
        links = self._preview_links(meta["links"]) if meta and meta.get("links") else None
        retire = bool(meta.get("retire")) if meta else self._proposal_retire(p)
        return self._answer(p["id"], digest, p["expires"], cached[1], p["content_sha256"], target, audience,
                            p["expected_revision"], self._generation(), retire=retire, links=links)

    def _commit(self, r, claims, ev, deadline):
        if set(r) - {"protocol_version", "assertion", "proposal_id", "preview_digest", "expected_revision", "kind"}:
            raise Refusal("content_invalid")
        pid = r.get("proposal_id")
        if not isinstance(pid, str) or len(pid) > 64:
            raise Refusal("content_invalid")
        if self._is_document_proposal(pid, r, claims):
            return self._commit_document(r, pid, claims, ev, deadline)
        p = self._load(r, claims, {"protocol_version", "assertion", "proposal_id", "preview_digest", "expected_revision"})
        if p["status"] == "committed":
            self._authority(claims, ev)
            ev.update(proposal_id=p["id"], target_compartment=p["target_cid"], content_sha256=p["content_sha256"],
                      basis=p.get("basis_kind") if p.get("basis_kind") in BASIS_KINDS else None)
            if self.native is not None:
                # N4: a repeated commit re-verifies the stored note before it answers `committed` again.
                return self._native_answer(p, json.loads(p["result_json"]), claims, ev, deadline)
            self.state.write_event({**self._public(ev), "phase": "decision", "decision": "allow", "reason": "allowed"})
            ev["_logged"] = True
            return json.loads(p["result_json"])           # C.8 step 8: idempotent
        self._open(p)
        if r.get("expected_revision") != p["expected_revision"]:
            raise Refusal("preview_mismatch")
        _W, scope, account, target, _audience, digest = self._reresolve(p, claims, ev, deadline)
        if r.get("preview_digest") != p["digest"]:
            raise Refusal("preview_mismatch")
        if digest != p["digest"]:
            raise Refusal("audience_changed")             # the caller previews again
        day = int(time.time()) // 86400 * 86400
        if self.state.daily_commits(account, day) >= self.daily_commits:
            raise Refusal("daily_cap")
        # C.8 step 4: the write-ahead ledger event precedes any Knowledge Fabric call (fail -> unavailable).
        self.state.write_event({**self._public(ev), "phase": "write-intent", "decision": "allow", "reason": "allowed"})
        ev["_logged"] = True
        if self.native is not None:
            return self._commit_native(p, claims, ev, target, deadline)
        try:
            status, data = self._kf("/v1/write/commit", {"preview_id": p["kf_preview_id"]},
                                    self._relay_headers(account, ev["decision_id"]), deadline)
        except Refusal as refusal:
            # transport failure after the intent: the write may or may not have landed; close the intent
            self.state.write_event({**self._public(ev), "phase": "write-commit", "decision": "deny",
                                    "reason": refusal.reason})
            raise
        if status != 200 or not isinstance(data, dict) or data.get("written") != p["kf_path"]:
            refusal = self._kf_refusal(status, data, KF_COMMIT_CODES) if status != 200 else Refusal("internal_error")
            self._close(p["id"], "refused")
            self.state.write_event({**self._public(ev), "phase": "write-commit", "decision": "deny",
                                    "reason": refusal.reason, "kf_code": refusal.kf_code})
            raise refusal
        ref = note_ref(p["kf_path"])
        verified = self._read_back(ref, target, p["content_sha256"], claims, deadline)
        if not verified:
            self._close(p["id"], "unverified")
            self.state.write_event({**self._public(ev), "phase": "write-anomaly", "decision": "deny",
                                    "reason": "commit_unverified"})
            raise Refusal("commit_unverified", ref=ref, compartment=commit_compartment(target))
        committed = int(time.time())
        result = {"protocol_version": PROTOCOL_VERSION, "status": "committed", "ref": ref,
                  "compartment": commit_compartment(target),
                  "sha256": p["content_sha256"], "committed_at": _iso(committed)}
        self.state.commit_proposal(
            p["id"],
            committed,
            result,
            {**self._public(ev), "phase": "write-commit", "decision": "allow", "reason": "allowed"},
        )
        with self._lock:
            self._bytes.pop(p["id"], None)
            self._meta.pop(p["id"], None)
        return result

    def _close(self, pid, status):
        self.state.close(pid, status)
        with self._lock:
            self._bytes.pop(pid, None)
            self._meta.pop(pid, None)

    # ------------------------------------------------------------------------- the native target (N4)
    def _commit_native(self, p, claims, ev, target, deadline):
        """C.8 steps 5-6 on the native store. The write-intent event is already appended (step 4). The private-marker
        scan runs first (parity egress_blocked, where the broker scans: at commit); then ONE store transaction writes
        the note and closes the proposal with its write-commit event; then the read-back through the read login."""
        with self._lock:
            self._purge(int(time.time()))
            cached = self._bytes.get(p["id"])
            meta = self._meta.get(p["id"])
        if cached is None:
            # A concurrent commit of this proposal may have written it and dropped the bytes meanwhile: its stored
            # result answers (re-verified), as the row lock answers the commits that wait on it.
            current = self.state.load(p["id"])
            if current is not None and current["status"] == "committed":
                return self._native_answer(current, json.loads(current["result_json"]), claims, ev, deadline)
            self.state.write_event({**self._public(ev), "phase": "write-commit", "decision": "deny",
                                    "reason": "proposal_expired"})
            raise Refusal("proposal_expired")             # a restarted RelayBrain holds no bytes (C.1)
        raw = cached[1]
        if target.kind != "personal" and governor_native.egress_hit(raw.decode("utf-8"), self.native.markers):
            self._close(p["id"], "refused")
            self.state.write_event({**self._public(ev), "phase": "write-commit", "decision": "deny",
                                    "reason": "egress_blocked"})
            raise Refusal("egress_blocked")
        committed = int(time.time())
        result = {"protocol_version": PROTOCOL_VERSION, "status": "committed", "ref": p["ref"],
                  "compartment": commit_compartment(target), "sha256": p["content_sha256"], "committed_at": _iso(committed)}
        target_key = (target.kind, target.stable_id)
        authority = meta.get("authority", "agent-derived") if meta else "agent-derived"
        retire = bool(meta.get("retire")) if meta else self._proposal_retire(p)
        links = meta.get("links", ()) if meta else ()
        try:
            outcome, stored = self.native.write_note(p, raw, committed, result, deadline,
                                                     target.stable_id if target.kind == "project" else None,
                                                     target_key, self.daily_commits,
                                                     authority=authority, retire=retire, links=links)
        except Refusal as refusal:
            if refusal.code != "unavailable":             # nothing was written; this proposal is spent
                self._close(p["id"], "refused")
            self.state.write_event({**self._public(ev), "phase": "write-commit", "decision": "deny",
                                    "reason": refusal.reason})
            raise
        if outcome == "committed":                        # another commit of this proposal wrote it (row lock)
            return self._native_answer(p, stored, claims, ev, deadline)
        if not self._native_read_back(p, target, claims, deadline):
            self.state.unverified(p["id"], {**self._public(ev), "phase": "write-anomaly", "decision": "deny",
                                            "reason": "commit_unverified"})
            with self._lock:
                self._bytes.pop(p["id"], None)
                self._meta.pop(p["id"], None)
            raise Refusal("commit_unverified", ref=p["ref"], compartment=commit_compartment(target))
        # The kf target's order (C.8 step 6): write-commit is appended after the read-back verified the note.
        self.state.write_event({**self._public(ev), "phase": "write-commit", "decision": "allow", "reason": "allowed"})
        with self._lock:
            self._bytes.pop(p["id"], None)
            self._meta.pop(p["id"], None)
        return result

    def _native_answer(self, p, stored, claims, ev, deadline):
        """C.8 step 8 on the native store: the stored result, after the stored note is read back again."""
        with self._control_conn() as c:
            row = self._compartment(c, p["target_cid"])
        target = self._as_target(row, p["account"]) if row is not None else None
        if target is None or not self._native_read_back(p, target, claims, deadline):
            ev["_logged"] = True
            self.state.write_event({**self._public(ev), "phase": "write-anomaly", "decision": "deny",
                                    "reason": "commit_unverified"})
            raise Refusal("commit_unverified", ref=p["ref"], compartment=commit_compartment(target) if target else None)
        self.state.write_event({**self._public(ev), "phase": "decision", "decision": "allow", "reason": "allowed"})
        ev["_logged"] = True
        return stored

    def _native_read_back(self, p, target, claims, deadline):
        """C.8 step 6 on the native store, inside the request deadline: the head of the written ref, read through the
        READ login, carries the proposal's sha256, is live (no tombstone, no erasure request; or tombstoned for a
        retire proposal), is a note of its type, in the target's store compartment, owned by the account; the CAS bytes
        hash to the same sha256; and the target is readable under the caller's CURRENT relay-side scope."""
        try:
            _W, scope, _basis, _account, _groups, _shared = self.control.write_scope(claims)
            head = self.native.note_head(p["ref"])
        except (Denied, StoreUnavailable, TimeoutError, AuditUnavailable, sqlite3.Error, OSError):
            return False
        if head is None or time.monotonic() > deadline:
            return False
        with self._control_conn() as c:
            cid = self._relay_cid(c, head)
        data = self.native.blob(p["content_sha256"])
        if self._proposal_retire(p):
            head = {**head, "tombstoned": not head["tombstoned"]}
        return (cid == target.cid and head["content_sha256"] == p["content_sha256"] and not head["tombstoned"]
                and not head["erasure_requested"] and head["kind"] == "docs"
                and head["category"] == note_category(p["note_type"]) and head["owner_account"] == p["account"]
                and data is not None and hashlib.sha256(data).hexdigest() == p["content_sha256"]
                and admits(scope, _OwnerOnly((cid,), target.kind == "personal")))

    def _read_back(self, ref, target, content_sha, claims, deadline):
        """C.8 step 6: read the note back through the RB-5 hydrate path under the caller's CURRENT scope;
        the stored bytes' sha256 must equal the proposal's content_sha256, in the target compartment.
        The read-back runs inside the REQUEST deadline, never past it: an exhausted budget (or a read that
        answers after the deadline) is a failed read-back, so commit_unverified, never a late `committed`."""
        try:
            _W, scope, _basis, _account, _groups, _shared = self.control.write_scope(claims)
            item = self.driver.hydrate(ref, scope, min(deadline, time.monotonic() + self.kf_timeout))
        except (Denied, StoreUnavailable, TimeoutError, AuditUnavailable, sqlite3.Error, OSError):
            return False
        if time.monotonic() > deadline:
            return False
        data = item.get("data")
        return (isinstance(data, bytes) and hashlib.sha256(data).hexdigest() == content_sha
                and item.get("sha256") == content_sha and item.get("compartment") == target.cid
                and admits(scope, _OwnerOnly((item["compartment"],), item.get("owner_only") is True)))

    # ------------------------------------------------------------------------- DD-2: Document Write & Status
    def _probe_document(self, path, media_type):
        if media_type in DOC_TEXT_MEDIA_TYPES:
            return probe_document_file(path, media_type)
        digester = self.digester
        if digester is None:
            raise Refusal("media_type_unsupported")
        with open(path, "rb") as f:
            head = f.read(64)
        refused = _parsers.inspect_refused_magic(head, media_type)
        if refused is not None:
            raise Refusal(refused[0])
        if not binary_magic_ok(head, media_type):
            raise Refusal("media_mismatch")
        return digester(path, media_type)

    def _is_document_proposal(self, pid: str, r: dict, claims: dict) -> bool:
        if r.get("kind") == "document" or (claims.get("_knd_explicit") and claims.get("knd") == "document"):
            return True
        if self.native is not None:
            try:
                return self.native.load_document_proposal(pid) is not None
            except Exception:
                return False
        return False

    def startup_expire_documents(self):
        """Restart rule (§4, N12): on Governor startup, mark every open document proposal expired (clearing
        sample and original_filename) and unlink its staging file."""
        if self.doc_store is not None:
            self.doc_store.startup_expire_documents(self.doc_staging_dir)

    def run_document_janitor(self, *, orphan_age_seconds: float = 600.0):
        """Janitor (§4, N12): transition open proposals past expires_at -> expired (clearing sample and
        original_filename) under FOR UPDATE row lock and only then unlink the staging file; also unlink
        orphan staging files older than TTL + 60s (600s)."""
        if self.doc_store is not None:
            self.doc_store.run_document_janitor(self.doc_staging_dir, orphan_age_seconds=orphan_age_seconds)

    def start_janitor(self, interval_seconds: float = 60.0):
        """Start the periodic 60s document proposal janitor thread (§4)."""
        if self.doc_store is None:
            return
        with self._lock:
            if self._janitor_thread is not None and self._janitor_thread.is_alive():
                return
            self._janitor_stop = threading.Event()
            stop_evt = self._janitor_stop

            def _loop():
                while not stop_evt.wait(timeout=max(0.1, float(interval_seconds))):
                    try:
                        self.run_document_janitor()
                    except Exception:
                        pass

            t = threading.Thread(target=_loop, name="rb-doc-janitor", daemon=True)
            self._janitor_thread = t
            t.start()

    def stop_janitor(self):
        """Stop the periodic document janitor thread cleanly."""
        with self._lock:
            stop_evt = self._janitor_stop
            t = self._janitor_thread
            self._janitor_thread = None
        stop_evt.set()
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=2.0)

    def janitor_running(self) -> bool:
        with self._lock:
            return self._janitor_thread is not None and self._janitor_thread.is_alive()

    def _check_document_quotas(self, account: str, project_id: str | None, add_bytes: int, day: int) -> None:
        if self.doc_store.daily_document_bytes(account, day) + add_bytes > self.doc_daily_bytes:
            raise Refusal("daily_bytes")
        checker = getattr(self.doc_store, "check_document_quotas", None)
        if checker is not None:
            refusal = checker(
                account,
                project_id,
                add_bytes,
                lifetime_bytes_default=getattr(self, "doc_lifetime_bytes", DOC_DEFAULT_LIFETIME_BYTES),
                project_quotas_fallback=getattr(self, "doc_project_quotas", None),
            )
            if refusal is not None:
                raise Refusal("daily_bytes", reason=refusal)

    def _check_free_space(self, needed_bytes: int = 0):
        st_dir = self.doc_staging_dir
        if self._free_bytes_fn is not None:
            free = int(self._free_bytes_fn(st_dir))
        elif st_dir is not None and st_dir.exists():
            free = shutil.disk_usage(st_dir).free
        else:
            return
        if free < self.doc_min_free_bytes + int(needed_bytes):
            raise Refusal("store_full")

    @staticmethod
    def document_preview_digest(proposal_id, sha256_hex, byte_length, media_type, target_cid, readers,
                                probe_verdict_digest, action="create", ref=None):
        if readers in (None, "*"):
            reader_list = ["*"]
        else:
            reader_list = sorted(f"{r[0]}:{r[1]}" if isinstance(r, tuple) else str(r) for r in readers)
        payload = {
            "action": action,
            "audience_readers": reader_list,
            "byte_length": int(byte_length),
            "media_type": media_type or "",
            "probe_verdict_digest": probe_verdict_digest or "",
            "proposal_id": proposal_id,
            "sha256": sha256_hex or "",
            "target_compartment": target_cid,
        }
        if ref:
            payload["ref"] = ref
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    @staticmethod
    def _iter_stream(stream):
        if callable(stream):
            stream = stream()
        if hasattr(stream, "read"):
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                yield chunk
        else:
            for chunk in stream:
                if chunk:
                    yield chunk

    @staticmethod
    def _validate_target(target):
        if target is not None and not (
            isinstance(target, dict)
            and (
                target == {"kind": "default"}
                or target == {"kind": "personal"}
                or target == {"kind": "shared"}
                or target == {"kind": "public"}
                or (
                    set(target) == {"kind", "id"}
                    and target["kind"] == "compartment"
                    and isinstance(target["id"], str)
                    and 0 < len(target["id"]) <= 128
                )
                or (
                    set(target) == {"kind", "id"}
                    and target["kind"] in ("project", "group")
                    and isinstance(target["id"], str)
                    and _ACCOUNT_ID.fullmatch(target["id"])
                )
            )
        ):
            raise Refusal("content_invalid")

    @staticmethod
    def _validate_basis(basis):
        if basis is None:
            return []
        if not isinstance(basis, list) or len(basis) > MAX_BASIS:
            raise Refusal("content_invalid")
        for item in basis:
            if not isinstance(item, dict) or set(item) not in ({"ref", "compartment"}, {"source", "compartment"}):
                raise Refusal("content_invalid")
            if not all(isinstance(v, str) and 0 < len(v) <= 512 for v in item.values()):
                raise Refusal("content_invalid")
        return basis

    def propose_media_stream(self, *, assertion: str, meta_header: str, content_type: str, stream):
        """PUT /knowledge/write/media/propose (ATT-B8, §9 Sizes; E1258).
        Audio and video only, up to 256 MiB, chunked <=4 MiB in CAS with independent 1/2 staging ceiling."""
        ev = {"decision_id": str(uuid.uuid4()), "op": "propose"}
        deadline = time.monotonic() + max(self.deadline_seconds, 300.0)
        try:
            ct = (content_type or "").split(";", 1)[0].strip().lower()
            if ct != "application/octet-stream":
                raise Refusal("media_type_unsupported")
            claims = self._verify(assertion, "propose", ev)
            if claims.get("knd") != "document":
                raise Refusal("assertion_invalid")
            if self.doc_store is None:
                raise Refusal("media_type_unsupported")
            dsh = claims.get("dsh")
            dln = claims.get("dln")
            if not isinstance(dsh, str) or type(dln) is not int or dln < 1:
                raise Refusal("assertion_invalid")
            meta = _decode_doc_meta(meta_header)
            media_type = meta.get("media_type")
            if not getattr(self, "doc_writes_enabled", True):
                raise Refusal("media_type_unsupported")
            if media_type not in DOC_AUDIO_VIDEO_MEDIA_TYPES:
                raise Refusal("media_type_unsupported")
            if self.digester is None:
                raise Refusal("media_type_unsupported")
            orig_filename = _sanitize_filename(meta.get("original_filename"))
            if dln > getattr(self, "media_max_bytes", MEDIA_DEFAULT_MAX_BYTES):
                raise Refusal("too_large")
            return self._propose_binary_stream(
                ev=ev, claims=claims, dsh=dsh, dln=dln, meta=meta, media_type=media_type,
                orig_filename=orig_filename, stream=stream, deadline=deadline, upload_class="large_media",
            )
        except Refusal as refusal:
            return self._refuse(refusal, ev)
        except AuditUnavailable:
            return STATUS["unavailable"], self._refused("unavailable")
        except Exception:
            return self._refuse(Refusal("internal_error"), ev)

    def propose_document_stream(self, *, assertion: str, meta_header: str, content_type: str, stream):
        """PUT /knowledge/write/document/propose (§3.3, §3.4, §4, §8.1, §8.2).
        All pre-body checks run BEFORE reading a single byte from `stream`."""
        ev = {"decision_id": str(uuid.uuid4()), "op": "propose"}
        deadline = time.monotonic() + self.deadline_seconds
        try:
            ct = (content_type or "").split(";", 1)[0].strip().lower()
            if ct != "application/octet-stream":
                raise Refusal("media_type_unsupported")
            claims = self._verify(assertion, "propose", ev)
            if claims.get("knd") != "document":
                raise Refusal("assertion_invalid")
            if self.doc_store is None:
                raise Refusal("media_type_unsupported")
            dsh = claims.get("dsh")
            dln = claims.get("dln")
            if not isinstance(dsh, str) or type(dln) is not int:
                raise Refusal("assertion_invalid")
            meta = _decode_doc_meta(meta_header)
            media_type = meta.get("media_type")
            if not getattr(self, "doc_writes_enabled", True):
                raise Refusal("media_type_unsupported")
            if media_type in _parsers.REFUSED_ACTIVE_OFFICE_MEDIA_TYPES:
                raise Refusal("active_content")
            if media_type not in DOC_ALLOWED_MEDIA_TYPES:
                raise Refusal("media_type_unsupported")
            if media_type not in DOC_TEXT_MEDIA_TYPES and self.digester is None:
                raise Refusal("media_type_unsupported")       # §5 digester down: nothing un-scanned is committed
            orig_filename = _sanitize_filename(meta.get("original_filename"))
            if dln > self.doc_max_bytes:
                raise Refusal("too_large")
            return self._propose_binary_stream(
                ev=ev, claims=claims, dsh=dsh, dln=dln, meta=meta, media_type=media_type,
                orig_filename=orig_filename, stream=stream, deadline=deadline, upload_class="document",
            )
        except Refusal as refusal:
            return self._refuse(refusal, ev)
        except AuditUnavailable:
            return STATUS["unavailable"], self._refused("unavailable")
        except Exception:
            return self._refuse(Refusal("internal_error"), ev)

    def _propose_binary_stream(
        self, *, ev, claims, dsh, dln, meta, media_type, orig_filename, stream, deadline, upload_class: str
    ):
        inflight_reserved = False
        account = ""
        try:

            W, scope, account, groups, writers = self._authority(claims, ev)
            self._doc_account_admitted(account)
            attached_to = meta.get("attached_to")
            attached_to_ref = None
            att_comp = None
            if attached_to is not None:
                if not isinstance(attached_to, dict) or set(attached_to) != {"ref", "compartment"}:
                    raise Refusal("content_invalid")
                att_ref = attached_to.get("ref")
                att_comp = attached_to.get("compartment")
                if not is_note_ref(att_ref) or not isinstance(att_comp, str):
                    raise Refusal("content_invalid")
                attached_to_ref = att_ref

            target_req = meta.get("target")
            if target_req is not None:
                self._validate_target(target_req)
            elif att_comp is not None:
                target_req = {"kind": "compartment", "id": att_comp}
            target = self._resolve_target(target_req, claims, account)
            self._doc_target_admitted(target)
            self._doc_binary_admitted(target, media_type)
            if att_comp is not None and target.cid != att_comp:
                raise Refusal("target_mismatch")
            if target.cid not in W:
                raise Refusal("target_not_writable")
            ev["target_compartment"] = target.cid
            if claims.get("tsk") is not None and target.kind == "base":
                raise Refusal("task_context_shared_target_forbidden")

            store_kind, stable = (target.kind, target.stable_id)
            try:
                store_cid = self.doc_store.store_compartment(store_kind, stable)
            except (StoreUnavailable, TimeoutError):
                raise Refusal("unavailable", reason="store_unavailable") from None
            if store_cid is None or (self.native is None and store_cid != target.cid):
                raise Refusal("target_not_writable")

            now = int(time.time())
            if upload_class == "large_media":
                acct_lm, global_lm = (
                    self.doc_store.open_large_media_counts(account)
                    if hasattr(self.doc_store, "open_large_media_counts")
                    else (0, 0)
                )
                max_lm_acct = getattr(self, "media_max_open_per_account", MEDIA_DEFAULT_MAX_OPEN_PER_ACCOUNT)
                max_lm_glob = getattr(self, "media_max_open_global", MEDIA_DEFAULT_MAX_OPEN_GLOBAL)
                with self._lock:
                    inf_lm = self._inflight_media_streams.get(account, 0)
                    inf_lm_g = self._inflight_media_global
                    if acct_lm + inf_lm >= max_lm_acct or global_lm + inf_lm_g >= max_lm_glob:
                        raise Refusal("staging_full")
                    self._inflight_media_streams[account] = inf_lm + 1
                    self._inflight_media_global = inf_lm_g + 1
            else:
                acct_open, acct_bytes, global_bytes = self.doc_store.open_document_counts(account)
                with self._lock:
                    inf_c, inf_b = self._inflight_doc_streams.get(account, (0, 0))
                    inf_g = self._inflight_doc_bytes_global
                    if (acct_open + inf_c >= self.doc_max_open_per_account
                            or acct_bytes + inf_b + dln > self.doc_max_staged_account
                            or global_bytes + inf_g + dln > self.doc_max_staged_global):
                        raise Refusal("staging_full")
                    self._inflight_doc_streams[account] = (inf_c + 1, inf_b + dln)
                    self._inflight_doc_bytes_global = inf_g + dln
            inflight_reserved = True
            day = now // 86400 * 86400
            if self.doc_state.daily_commits(account, day) >= self.daily_commits:
                raise Refusal("daily_cap")
            propose_project_id = target.stable_id if target.kind == "project" else None
            self._check_document_quotas(account, propose_project_id, dln, day)
            self._check_free_space((2 * dln) if upload_class == "large_media" else dln)

            if orig_filename and secret_suspect(orig_filename):
                raise Refusal("content_secret_suspect")

            basis_items = list(self._validate_basis(meta.get("basis")))
            if attached_to is not None:
                basis_items.append(attached_to)
            resolved = self._basis(basis_items, scope, deadline)
            task_project = claims.get("prj")
            doc_basis = self._document_basis_kind(task_project, "prj" in claims, target)
            ev["basis"] = doc_basis
            audience, (readers, _kf_class) = self._check_rule(
                target, doc_basis, task_project, account, groups, resolved, W, writers,
                native_text=self.doc_store is not None,
            )

            # All pre-body checks passed — now stream body to staging!
            st_dir = self.doc_staging_dir
            if st_dir is None:
                raise Refusal("unavailable", reason="store_unavailable")
            st_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            staging_name = f"rb-tmp-{os.getpid()}-{secrets.token_hex(16)}"
            staging_path = st_dir / staging_name
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(str(staging_path), flags, 0o600)
            try:
                hasher = hashlib.sha256()
                written = 0
                manifest_chunks = []
                ch_hasher = hashlib.sha256()
                ch_offset = 0
                ch_len = 0
                try:
                    for chunk in self._iter_stream(stream):
                        if not isinstance(chunk, (bytes, bytearray, memoryview)):
                            raise Refusal("content_invalid")
                        raw_chunk = bytes(chunk)
                        if written + len(raw_chunk) > dln:
                            allowed_slice = dln + 1 - written
                            if allowed_slice > 0:
                                os.write(fd, raw_chunk[:allowed_slice])
                            raise Refusal("length_mismatch")
                        os.write(fd, raw_chunk)
                        hasher.update(raw_chunk)
                        written += len(raw_chunk)
                        if upload_class == "large_media":
                            pos = 0
                            while pos < len(raw_chunk):
                                take = min(len(raw_chunk) - pos, MEDIA_CHUNK_BYTES - ch_len)
                                ch_hasher.update(raw_chunk[pos : pos + take])
                                ch_len += take
                                pos += take
                                if ch_len == MEDIA_CHUNK_BYTES:
                                    manifest_chunks.append({
                                        "index": len(manifest_chunks),
                                        "offset": ch_offset,
                                        "length": ch_len,
                                        "sha256": ch_hasher.hexdigest(),
                                    })
                                    ch_offset += ch_len
                                    ch_len = 0
                                    ch_hasher = hashlib.sha256()
                    if written != dln:
                        raise Refusal("length_mismatch")
                    actual_sha = hasher.hexdigest()
                    if actual_sha != dsh:
                        raise Refusal("digest_mismatch")
                    if upload_class == "large_media" and ch_len > 0:
                        manifest_chunks.append({
                            "index": len(manifest_chunks),
                            "offset": ch_offset,
                            "length": ch_len,
                            "sha256": ch_hasher.hexdigest(),
                        })
                    os.fsync(fd)
                finally:
                    os.close(fd)

                manifest_sha256 = None
                if upload_class == "large_media":
                    _m_bytes, manifest_sha256 = blobstore.canonical_large_media_manifest(
                        whole_sha256=actual_sha,
                        total_bytes=dln,
                        media_type=media_type,
                        chunks=manifest_chunks,
                    )

                try:
                    probe = self._probe_fn(staging_path, media_type)
                except Refusal:
                    raise
                except Exception:
                    raise Refusal("inspection_failed") from None

                scan_list = _probe_answer_scan(probe)
                scan_list = self._apply_malware_scan(staging_path, dln, scan_list)
                raw_sample = probe.get("sample_unfenced") or ""
                full_text = probe.get("full_text")
                scan_target = full_text if full_text is not None else raw_sample
                if scan_target and secret_suspect(scan_target):
                    raise Refusal("content_secret_suspect")

                truncated_sample = _truncate_utf8(raw_sample, DOC_SAMPLE_MAX_BYTES) if raw_sample else ""
                fenced_sample = (
                    _fence_document_sample(truncated_sample)
                    if truncated_sample
                    else ("none (scanned; OCR after commit)" if media_type == "application/pdf" else None)
                )
                verdicts = {item["check"]: item["result"] for item in scan_list}
                verdict_digest = hashlib.sha256(
                    json.dumps(verdicts, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()

                proposal_id = str(uuid.uuid4())
                if upload_class == "large_media":
                    proposal_ttl = MEDIA_TTL_BASE_SECONDS + MEDIA_TTL_PER_STEP_SECONDS * (
                        (dln + MEDIA_TTL_STEP_BYTES - 1) // MEDIA_TTL_STEP_BYTES
                    )
                else:
                    proposal_ttl = self.ttl
                expires = int(time.time()) + proposal_ttl
                preview_digest = self.document_preview_digest(
                    proposal_id, actual_sha, dln, media_type, target.cid, readers, verdict_digest, "create"
                )
                ev.update(proposal_id=proposal_id, audience_digest=preview_digest, content_sha256=actual_sha)
                prop_record = {
                    "proposal_id": proposal_id,
                    "sub": claims["sub"],
                    "account": account,
                    "acting_principal": claims["sub"],
                    "action": "create",
                    "ref": None,
                    "target_compartment": store_cid,
                    "target_cid": target.cid,
                    "target_kind": target.kind,
                    "store_compartment": store_cid,
                    "project": task_project,
                    "task": claims.get("tsk"),
                    "sha256": actual_sha,
                    "byte_length": dln,
                    "media_type": media_type,
                    "staging_name": staging_name,
                    "original_filename": orig_filename,
                    "attached_to_ref": attached_to_ref,
                    "probe_verdicts": verdicts,
                    "probe_verdict_digest": verdict_digest,
                    "scan": scan_list,
                    "pages": probe.get("pages"),
                    "dimensions": probe.get("dimensions"),
                    "sample": fenced_sample,
                    "preview_digest": preview_digest,
                    "state": "open",
                    "expires": expires,
                    "expires_epoch": expires,
                    "upload_class": upload_class,
                    "manifest_sha256": manifest_sha256,
                    "manifest_chunks": manifest_chunks if upload_class == "large_media" else None,
                }
                event = {**self._public(ev), "phase": "decision", "decision": "allow", "reason": "allowed"}
                insert_kwargs = {
                    "max_open_proposals_per_account": self.doc_max_open_per_account,
                    "max_staged_bytes_per_account": self.doc_max_staged_account,
                    "max_staged_bytes_global": self.doc_max_staged_global,
                }
                if upload_class == "large_media":
                    insert_kwargs["max_open_large_media_per_account"] = getattr(
                        self, "media_max_open_per_account", MEDIA_DEFAULT_MAX_OPEN_PER_ACCOUNT
                    )
                    insert_kwargs["max_open_large_media_global"] = getattr(
                        self, "media_max_open_global", MEDIA_DEFAULT_MAX_OPEN_GLOBAL
                    )
                self.doc_store.insert_document_proposal(
                    prop_record,
                    event,
                    self.doc_state,
                    **insert_kwargs,
                )
                ev["_logged"] = True
                with self._lock:
                    if upload_class == "large_media":
                        cur_lm = self._inflight_media_streams.get(account, 1)
                        if cur_lm <= 1:
                            self._inflight_media_streams.pop(account, None)
                        else:
                            self._inflight_media_streams[account] = cur_lm - 1
                        self._inflight_media_global = max(0, self._inflight_media_global - 1)
                    else:
                        cur_c, cur_b = self._inflight_doc_streams.get(account, (1, dln))
                        if cur_c <= 1:
                            self._inflight_doc_streams.pop(account, None)
                        else:
                            self._inflight_doc_streams[account] = (cur_c - 1, max(0, cur_b - dln))
                        self._inflight_doc_bytes_global = max(0, self._inflight_doc_bytes_global - dln)
                    inflight_reserved = False
                    self._doc_meta[proposal_id] = {
                        "action": "create",
                        "ref": None,
                        "target_cid": target.cid,
                        "target_kind": target.kind,
                        "store_compartment": store_cid,
                        "project": task_project,
                        "task": claims.get("tsk"),
                        "attached_to_ref": attached_to_ref,
                        "basis": basis_items,
                        "probe_verdict_digest": verdict_digest,
                        "scan": scan_list,
                        "pages": probe.get("pages"),
                        "dimensions": probe.get("dimensions"),
                    }
            except BaseException:
                try:
                    staging_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise

            return 200, self._document_proposal_response(
                proposal_id=proposal_id,
                action="create",
                preview_digest=preview_digest,
                expires_at=expires,
                sha256_hex=actual_sha,
                byte_length=dln,
                media_type=media_type,
                orig_filename=orig_filename,
                pages=probe.get("pages"),
                dimensions=probe.get("dimensions"),
                verdicts=verdicts,
                scan_list=scan_list,
                sample=fenced_sample,
                target=target,
                audience=audience,
                attached_to_ref=attached_to_ref,
            )
        finally:
            if inflight_reserved:
                with self._lock:
                    if upload_class == "large_media":
                        cur_lm = self._inflight_media_streams.get(account, 1)
                        if cur_lm <= 1:
                            self._inflight_media_streams.pop(account, None)
                        else:
                            self._inflight_media_streams[account] = cur_lm - 1
                        self._inflight_media_global = max(0, self._inflight_media_global - 1)
                    else:
                        cur_c, cur_b = self._inflight_doc_streams.get(account, (1, dln))
                        if cur_c <= 1:
                            self._inflight_doc_streams.pop(account, None)
                        else:
                            self._inflight_doc_streams[account] = (cur_c - 1, max(0, cur_b - dln))
                        self._inflight_doc_bytes_global = max(0, self._inflight_doc_bytes_global - dln)

    @staticmethod
    def _document_proposal_response(*, proposal_id, action, preview_digest, expires_at, sha256_hex, byte_length,
                                    media_type, orig_filename, pages, dimensions, verdicts, scan_list, sample, target,
                                    audience, attached_to_ref=None, ref=None, quarantine_sha256=None,
                                    quarantine_reason=None):
        comp_obj = {"id": target.cid, "label": target.label[:128], "kind": target.kind,
                    "stable_id": target.stable_id if target.kind in ("group", "project") else None}
        preview = {
            "action": action,
            "sha256": sha256_hex,
            "byte_length": byte_length,
            "media_type": media_type,
            "original_filename": orig_filename,
            "pages": pages,
            "dimensions": dimensions,
            "verdicts": verdicts,
            "scan": scan_list,
            "sample": sample,
            "target": {"compartment": dict(comp_obj)},
            "audience": audience,
        }
        if attached_to_ref:
            preview["attached_to"] = {"ref": attached_to_ref, "compartment": target.cid}
        if ref:
            preview["ref"] = ref
        if action == "review-release":
            preview["reads_resume"] = True
            preview["original_reads_will_resume"] = True
            preview["quarantine_sha256"] = quarantine_sha256
            if quarantine_reason:
                preview["quarantine_reason"] = quarantine_reason
        ans = {
            "protocol_version": PROTOCOL_VERSION,
            "status": "proposed",
            "kind": "document",
            "action": action,
            "proposal_id": proposal_id,
            "preview_digest": preview_digest,
            "expires_at": _iso(expires_at),
            "sha256": sha256_hex,
            "byte_length": byte_length,
            "media_type": media_type,
            "target": {"compartment": dict(comp_obj)},
            "resolved_target": _resolved_target_echo(target),
            "audience": audience,
            "preview": preview,
        }
        if ref:
            ans["ref"] = ref
        return ans

    def _resolve_doc_relay_cid(self, store_compartment_id: str) -> str | None:
        if self.doc_store is None:
            return None
        with self._control_conn() as c:
            if c is None:
                return self.control.resolve_store_cid(str(store_compartment_id))
            rows = c.execute(
                "SELECT id, kind, stable_id FROM compartments WHERE deployment=? AND state='active'",
                (self.deployment,),
            ).fetchall()
        for cid, kind, stable in rows:
            s_kind, s_stable = (kind, stable)
            if self.doc_store.store_compartment(s_kind, s_stable) == str(store_compartment_id):
                return cid
        return None

    def _load_doc_info(self, ref: str) -> dict | None:
        if self.doc_store is None:
            return None
        row = self.doc_store.document_row(ref)
        if row is None:
            return None
        relay_cid = self._resolve_doc_relay_cid(str(row["compartment_id"]))
        return {
            "ref": ref,
            "compartment_id": str(row["compartment_id"]),
            "relay_cid": relay_cid,
            "owner_account": row["owner_account"],
            "media_type": row["media_type"],
            "byte_length": int(row["byte_length"]),
            "original_sha256": row["content_sha256"],
            "original_filename": row.get("original_filename"),
            "digestion_state": (
                "stored-only:" + row["digestion_state"][len("absent:stored-only-"):]
                if isinstance(row.get("digestion_state"), str) and row["digestion_state"].startswith("absent:stored-only-")
                else row["digestion_state"]
            ),
            "review_paused": bool(row.get("review_paused")),
            "quarantine_sha256": row.get("quarantine_sha256"),
            "quarantine_reason": (row.get("probe_verdicts") or {}).get("quarantine") if isinstance(row.get("probe_verdicts"), dict) else None,
            "released_sha256": row.get("released_sha256"),
            "derived_ref": row.get("derived_ref"),
            "enriched_by": row.get("enriched_by"),
            "tombstoned": bool(row.get("tombstoned")),
            "erased": bool(row.get("erased") or row.get("erasure_open")),
            "is_large_media": bool(row.get("is_large_media")),
            "manifest_sha256": row.get("manifest_sha256"),
        }

    def _propose_document_json(self, r, claims, ev, deadline):
        """POST /knowledge/write/propose with kind == 'document' for retire and review-release."""
        if claims.get("knd") != "document":
            raise Refusal("assertion_invalid")
        if self.doc_store is None:
            raise Refusal("media_type_unsupported")
        action = r.get("action")
        ref = r.get("ref")
        if action not in ("retire", "review-release") or not isinstance(ref, str) or not DOC_REF_RE.fullmatch(ref):
            raise Refusal("content_invalid")
        if action == "review-release":
            if claims.get("rel") is not True or claims.get("via") != "session":
                raise Refusal("not_released_by_owner")

        W, scope, account, groups, writers = self._authority(claims, ev)
        self._doc_account_admitted(account)
        doc = self._load_doc_info(ref)
        if doc is None or doc["tombstoned"] or doc["erased"]:
            raise Refusal("revision_conflict")
        cid = doc["relay_cid"]
        with self._control_conn() as c:
            row = self._compartment(c, cid) if cid else None
        if cid is None or row is None or not admits(scope, _OwnerOnly((cid,), row[1] == "personal")):
            raise Refusal("target_not_writable")
        if doc["owner_account"] != account:
            raise Refusal("not_own_note" if action == "retire" else "not_released_by_owner")
        target = self._as_target(row, account)
        self._doc_target_admitted(target)
        if target.cid not in W:
            raise Refusal("target_not_writable")
        if claims.get("tsk") is not None and target.kind == "base":
            raise Refusal("task_context_shared_target_forbidden")

        if action == "review-release":
            if not doc["review_paused"] and doc["digestion_state"] != "quarantined":
                raise Refusal("revision_conflict")

        now = int(time.time())
        day = now // 86400 * 86400
        if self.doc_state.daily_commits(account, day) >= self.daily_commits:
            raise Refusal("daily_cap")

        task_project = target.stable_id if target.kind == "project" else claims.get("prj")
        doc_basis = self._document_basis_kind(task_project, "prj" in claims, target)
        ev["basis"] = doc_basis
        audience, (readers, _kf_class) = self._check_rule(
            target, doc_basis, task_project, account, groups, [], W, writers,
            native_text=self.doc_store is not None,
        )
        verdicts = (
            {"quarantine": doc.get("quarantine_reason") or "quarantined", "action": "review-release",
             "quarantine_sha256": doc.get("quarantine_sha256"), "ref": ref}
            if action == "review-release"
            else {"action": "retire", "ref": ref}
        )
        scan_list = [{"check": k, "result": str(v)} for k, v in verdicts.items()]
        verdict_digest = hashlib.sha256(
            json.dumps(verdicts, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        proposal_id = str(uuid.uuid4())
        expires = now + self.ttl
        preview_digest = self.document_preview_digest(
            proposal_id, doc["original_sha256"], doc["byte_length"], doc["media_type"],
            target.cid, readers, verdict_digest, action, ref=ref
        )
        ref_sha = hashlib.sha256(ref.encode()).hexdigest()
        ev.update(proposal_id=proposal_id, target_compartment=target.cid, audience_digest=preview_digest,
                  content_sha256=doc["original_sha256"], kf_path_sha256=ref_sha)
        prop_record = {
            "proposal_id": proposal_id,
            "sub": claims["sub"],
            "account": account,
            "acting_principal": claims["sub"],
            "action": action,
            "ref": ref,
            "target_compartment": doc["compartment_id"],
            "target_cid": target.cid,
            "target_kind": target.kind,
            "store_compartment": doc["compartment_id"],
            "project": task_project,
            "task": claims.get("tsk"),
            "sha256": doc["original_sha256"],
            "byte_length": doc["byte_length"],
            "media_type": doc["media_type"],
            "staging_name": None,
            "original_filename": doc.get("original_filename"),
            "attached_to_ref": None,
            "probe_verdicts": verdicts,
            "probe_verdict_digest": verdict_digest,
            "scan": scan_list,
            "pages": None,
            "dimensions": None,
            "sample": None,
            "preview_digest": preview_digest,
            "upload_class": "large_media" if doc.get("is_large_media") else "document",
            "manifest_sha256": doc.get("manifest_sha256") if doc.get("is_large_media") else None,
            "state": "open",
            "expires": expires,
            "expires_epoch": expires,
        }
        event = {**self._public(ev), "phase": "decision", "decision": "allow", "reason": "allowed"}
        self.doc_store.insert_document_proposal(prop_record, event, self.doc_state)
        ev["_logged"] = True
        with self._lock:
            self._doc_meta[proposal_id] = {
                "action": action,
                "ref": ref,
                "target_cid": target.cid,
                "target_kind": target.kind,
                "store_compartment": doc["compartment_id"],
                "project": task_project,
                "task": claims.get("tsk"),
                "attached_to_ref": None,
                "basis": [],
                "probe_verdict_digest": verdict_digest,
                "scan": scan_list,
                "pages": None,
                "dimensions": None,
                "quarantine_sha256": doc.get("quarantine_sha256"),
                "quarantine_reason": doc.get("quarantine_reason"),
            }
        return self._document_proposal_response(
            proposal_id=proposal_id,
            action=action,
            preview_digest=preview_digest,
            expires_at=expires,
            sha256_hex=doc["original_sha256"],
            byte_length=doc["byte_length"],
            media_type=doc["media_type"],
            orig_filename=doc.get("original_filename"),
            pages=None,
            dimensions=None,
            verdicts=verdicts,
            scan_list=scan_list,
            sample=None,
            target=target,
            audience=audience,
            ref=ref,
            quarantine_sha256=doc.get("quarantine_sha256") if action == "review-release" else None,
            quarantine_reason=doc.get("quarantine_reason") if action == "review-release" else None,
        )

    def _load_doc_proposal(self, pid: str) -> dict | None:
        if self.doc_store is None:
            return None
        meta = self._doc_meta.get(pid) or {}
        row = self.doc_store.load_document_proposal(pid)
        if row is None:
            return None
        verdicts = row.get("probe_verdicts") or {}
        if isinstance(verdicts, str):
            verdicts = json.loads(verdicts)
        verdict_digest = meta.get("probe_verdict_digest") or hashlib.sha256(
            json.dumps(verdicts, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        action = meta.get("action") or verdicts.get("action") or "create"
        target_cid = meta.get("target_cid") or self._resolve_doc_relay_cid(str(row["target_compartment"]))
        return {
            **row,
            "action": action,
            "ref": meta.get("ref") or verdicts.get("ref"),
            "target_cid": target_cid,
            "store_compartment": str(row["target_compartment"]),
            "project": meta.get("project"),
            "task": meta.get("task"),
            "attached_to_ref": meta.get("attached_to_ref"),
            "basis": meta.get("basis") or [],
            "probe_verdicts": verdicts,
            "probe_verdict_digest": verdict_digest,
            "scan": meta.get("scan") or [{"check": k, "result": str(v)} for k, v in verdicts.items()],
            "pages": meta.get("pages"),
            "dimensions": meta.get("dimensions"),
            "quarantine_sha256": meta.get("quarantine_sha256") or verdicts.get("quarantine_sha256"),
            "quarantine_reason": meta.get("quarantine_reason") or verdicts.get("quarantine"),
        }

    def _reresolve_document(self, p, claims, ev, deadline):
        W, scope, account, groups, writers = self._authority(claims, ev)
        ev.update(proposal_id=p["proposal_id"], target_compartment=p["target_cid"], content_sha256=p["sha256"])
        if account != p["account"]:
            raise Refusal("proposal_expired")
        self._doc_account_admitted(account)
        with self._control_conn() as c:
            row = self._compartment(c, p["target_cid"])
            target = self._as_target(row, account) if row is not None else None
        if target is None or target.cid not in W:
            raise Refusal("target_not_writable")
        self._doc_target_admitted(target)
        if (claims.get("tsk") is not None or p.get("task") is not None) and target.kind == "base":
            raise Refusal("task_context_shared_target_forbidden")
        resolved = self._basis(p.get("basis") or [], scope, deadline)
        task_project = (
            (target.stable_id if target.kind == "project" else p.get("project"))
            if p["action"] != "create"
            else (p.get("project") or (target.stable_id if target.kind == "project" else None))
        )
        doc_basis = self._document_basis_kind(task_project, bool(p.get("task")), target)
        ev["basis"] = doc_basis
        audience, (readers, _kf_class) = self._check_rule(
            target, doc_basis, task_project, account, groups, resolved, W, writers,
            native_text=self.doc_store is not None,
        )
        digest = self.document_preview_digest(
            p["proposal_id"], p["sha256"], p["byte_length"], p["media_type"],
            target.cid, readers, p["probe_verdict_digest"], p["action"],
            ref=p.get("ref") if p["action"] != "create" else None
        )
        ev["audience_digest"] = digest
        return W, scope, account, target, audience, digest

    def _preview_document(self, pid, claims, ev, deadline):
        if claims.get("knd") != "document":
            raise Refusal("assertion_invalid")     # §3.3: an absent knd is a note (RB-11:181); C19 scopes by kind
        p = self._load_doc_proposal(pid)
        if p is None or p["sub"] != claims["sub"]:
            raise Refusal("proposal_expired")
        if p["state"] != "open" or p.get("is_expired"):
            raise Refusal("proposal_expired")
        if p["action"] == "create":
            st_name = p.get("staging_name")
            if not st_name or self.doc_staging_dir is None or not (self.doc_staging_dir / st_name).is_file():
                raise Refusal("proposal_expired")
        _W, _scope, _account, target, audience, digest = self._reresolve_document(p, claims, ev, deadline)
        event = {**self._public(ev), "phase": "decision", "decision": "allow", "reason": "allowed"}
        self.doc_store.set_document_digest(pid, digest, event, self.doc_state)
        ev["_logged"] = True
        return self._document_proposal_response(
            proposal_id=p["proposal_id"],
            action=p["action"],
            preview_digest=digest,
            expires_at=p["expires_epoch"],
            sha256_hex=p["sha256"],
            byte_length=p["byte_length"],
            media_type=p["media_type"],
            orig_filename=p.get("original_filename"),
            pages=p.get("pages"),
            dimensions=p.get("dimensions"),
            verdicts=p["probe_verdicts"],
            scan_list=p.get("scan") or [],
            sample=p.get("sample"),
            target=target,
            audience=audience,
            attached_to_ref=p.get("attached_to_ref"),
            ref=p.get("ref") if p["action"] != "create" else None,
            quarantine_sha256=p.get("quarantine_sha256") if p["action"] == "review-release" else None,
            quarantine_reason=p.get("quarantine_reason") if p["action"] == "review-release" else None,
        )

    def _commit_document(self, r, pid, claims, ev, deadline):
        if claims.get("knd") != "document":
            raise Refusal("assertion_invalid")     # §3.3: an absent knd is a note (RB-11:181); C19 scopes by kind
        p = self._load_doc_proposal(pid)
        if p is None or p["sub"] != claims["sub"]:
            raise Refusal("proposal_expired")
        if p["state"] != "open" or p.get("is_expired"):
            raise Refusal("proposal_expired")
        if r.get("preview_digest") != p["preview_digest"]:
            raise Refusal("preview_mismatch")
        _W, _scope, account, target, _audience, digest = self._reresolve_document(p, claims, ev, deadline)
        if digest != p["preview_digest"]:
            raise Refusal("audience_changed")
        now = int(time.time())
        day = now // 86400 * 86400
        if self.doc_state.daily_commits(account, day) >= self.daily_commits:
            raise Refusal("daily_cap")

        if p["action"] == "create":
            is_large_media = (p.get("upload_class") == "large_media")
            if is_large_media:
                deadline = time.monotonic() + max(self.deadline_seconds, 120.0)
            commit_project_id = target.stable_id if target.kind == "project" else None
            self._check_document_quotas(account, commit_project_id, int(p["byte_length"]), day)
            self._check_free_space((2 * int(p["byte_length"])) if is_large_media else int(p["byte_length"]))
            st_name = p.get("staging_name")
            if not st_name or self.doc_staging_dir is None or not (self.doc_staging_dir / st_name).is_file():
                raise Refusal("proposal_expired")

        self.doc_state.write_event({**self._public(ev), "phase": "write-intent", "decision": "allow", "reason": "allowed"})
        ev["_logged"] = True

        committed = int(time.time())
        authority = "human-authored" if claims.get("via") == "session" else "agent-derived"
        target_key = (target.kind, target.stable_id)
        project_id = target.stable_id if target.kind == "project" else None

        if p["action"] == "create":
            ref = f"doc/{secrets.token_hex(16)}"
            staging_path = self.doc_staging_dir / p["staging_name"]
            try:
                self._doc_binary_admitted(target, p.get("media_type"))
            except Refusal:
                self.doc_state.write_event({**self._public(ev), "phase": "write-commit", "decision": "deny",
                                            "reason": "target_not_writable"})
                raise
            if target.kind != "personal" and p.get("media_type") in DOC_TEXT_MEDIA_TYPES:
                try:
                    raw_doc = staging_path.read_bytes()
                except OSError:
                    self.doc_state.write_event({**self._public(ev), "phase": "write-commit", "decision": "deny",
                                                "reason": "proposal_expired"})
                    raise Refusal("proposal_expired") from None
                if hashlib.sha256(raw_doc).hexdigest() != p["sha256"]:
                    self.doc_state.write_event({**self._public(ev), "phase": "write-commit", "decision": "deny",
                                                "reason": "internal_error"})
                    raise Refusal("internal_error")
                try:
                    doc_text = raw_doc.decode("utf-8")
                except UnicodeDecodeError:
                    self.doc_state.write_event({**self._public(ev), "phase": "write-commit", "decision": "deny",
                                                "reason": "internal_error"})
                    raise Refusal("internal_error") from None
                orig_fn = p.get("original_filename") or ""
                if (governor_native.egress_hit(doc_text, self.doc_store.markers)
                        or (orig_fn and governor_native.egress_hit(orig_fn, self.doc_store.markers))):
                    self.doc_store.expire_document_proposal(pid, self.doc_staging_dir)
                    with self._lock:
                        self._doc_meta.pop(pid, None)
                    self.doc_state.write_event({**self._public(ev), "phase": "write-commit", "decision": "deny",
                                                "reason": "egress_blocked"})
                    raise Refusal("egress_blocked")
            title = p.get("original_filename") or ref
            commit_ev = {**self._public(ev), "phase": "write-commit", "decision": "allow", "reason": "allowed"}
            try:
                commit_max = getattr(self, "media_max_bytes", MEDIA_DEFAULT_MAX_BYTES) if is_large_media else self.doc_max_bytes
                commit_kwargs = {"max_bytes": commit_max}
                if hasattr(self.doc_store, "check_document_quotas"):
                    commit_kwargs["lifetime_bytes_limit"] = getattr(self, "doc_lifetime_bytes", DOC_DEFAULT_LIFETIME_BYTES)
                    commit_kwargs["project_quotas_fallback"] = getattr(self, "doc_project_quotas", None)
                self.doc_store.commit_document_create(
                    p,
                    staging_path,
                    ref,
                    target_key,
                    p["store_compartment"],
                    title,
                    authority,
                    project_id,
                    p.get("task"),
                    p["probe_verdicts"],
                    p.get("pages"),
                    "queued",
                    self.daily_commits,
                    self.doc_daily_bytes,
                    commit_ev,
                    self.doc_state,
                    deadline,
                    **commit_kwargs,
                )
            except Refusal as refusal:
                self.doc_state.write_event({**self._public(ev), "phase": "write-commit", "decision": "deny",
                                            "reason": refusal.reason})
                raise
            readback_sha = p["manifest_sha256"] if is_large_media else p["sha256"]
            if not self._document_read_back(ref, readback_sha, target, claims, deadline):
                self.doc_state.write_event({**self._public(ev), "phase": "write-anomaly", "decision": "deny",
                                            "reason": "commit_unverified"})
                raise Refusal("commit_unverified", ref=ref, compartment=commit_compartment(target))
            with self._lock:
                self._doc_meta.pop(pid, None)
            commit_ans = {
                "protocol_version": PROTOCOL_VERSION,
                "status": "committed",
                "kind": "document",
                "action": "create",
                "ref": ref,
                "compartment": commit_compartment(target),
                "sha256": p["sha256"],
                "byte_length": int(p["byte_length"]),
                "digestion": "queued",
                "committed_at": _iso(committed),
            }
            if is_large_media:
                commit_ans["category"] = "relaybrain:large-media"
                commit_ans["manifest_sha256"] = p["manifest_sha256"]
            return commit_ans

        if p["action"] == "retire":
            ref = p["ref"]
            commit_ev = {**self._public(ev), "phase": "write-commit", "decision": "allow", "reason": "allowed"}
            try:
                self.doc_store.commit_document_retire(p, ref, commit_ev, self.doc_state, deadline)
            except Refusal as refusal:
                self.doc_state.write_event({**self._public(ev), "phase": "write-commit", "decision": "deny",
                                            "reason": refusal.reason})
                raise
            with self._lock:
                self._doc_meta.pop(pid, None)
            return {
                "protocol_version": PROTOCOL_VERSION,
                "status": "committed",
                "kind": "document",
                "action": "retire",
                "ref": ref,
                "compartment": commit_compartment(target),
                "sha256": p["sha256"],
                "committed_at": _iso(committed),
            }

        if p["action"] == "review-release":
            if claims.get("via") != "session":
                raise Refusal("not_released_by_owner")
            ref = p["ref"]
            commit_ev = {**self._public(ev), "phase": "write-commit", "decision": "allow", "reason": "allowed"}
            try:
                released_sha = self.doc_store.commit_document_review_release(p, ref, commit_ev, self.doc_state, deadline)
            except Refusal as refusal:
                self.doc_state.write_event({**self._public(ev), "phase": "write-commit", "decision": "deny",
                                            "reason": refusal.reason})
                raise
            with self._lock:
                self._doc_meta.pop(pid, None)
            return {
                "protocol_version": PROTOCOL_VERSION,
                "status": "committed",
                "kind": "document",
                "action": "review-release",
                "ref": ref,
                "compartment": commit_compartment(target),
                "sha256": p["sha256"],
                "released_sha256": released_sha,
                "review_paused": False,
                "digestion": "queued",
                "committed_at": _iso(committed),
            }

        raise Refusal("content_invalid")

    def _document_read_back(self, ref, sha256_hex, target, claims, deadline):
        try:
            _W, scope, _basis, _account, _groups, _shared = self.control.write_scope(claims)
            doc = self._load_doc_info(ref)
        except (Denied, StoreUnavailable, TimeoutError, AuditUnavailable, sqlite3.Error, OSError):
            return False
        if doc is None or time.monotonic() > deadline:
            return False
        data = self.doc_store.blob(sha256_hex) if self.doc_store is not None else None
        return (doc["relay_cid"] == target.cid
                and doc["original_sha256"] == sha256_hex
                and not doc["tombstoned"]
                and not doc["erased"]
                and data is not None
                and hashlib.sha256(data).hexdigest() == sha256_hex
                and admits(scope, _OwnerOnly((target.cid,), target.kind == "personal")))

    @staticmethod
    def _status_refused():
        return 403, {"protocol_version": 2, "status": "refused", "code": "not_found"}

    def document_status(self, r):
        """POST /knowledge/document/status (§9.3, N9): under a read assertion (`ref` in JSON POST body).
        Returns `review_paused` and `quarantined` ONLY when the caller is the document's `owner_account`
        or an administrator (`adm == True`); to every other reader, omits those fields on live documents
        and refuses paused/quarantined documents with the exact same non-disclosing refusal as an absent head."""
        if not isinstance(r, dict):
            return 400, {"protocol_version": 2, "status": "refused", "code": "content_invalid"}
        assertion = r.get("assertion")
        ref = r.get("ref")
        if not isinstance(assertion, str) or not assertion:
            return self._status_refused()
        try:
            claims = self.guardian.verify(assertion)
            _W, scope, _basis, account, _groups, _shared = self.control.write_scope(claims)
        except Exception:
            return self._status_refused()
        if not isinstance(ref, str) or not DOC_REF_RE.fullmatch(ref):
            return self._status_refused()
        try:
            doc = self._load_doc_info(ref)
        except Exception:
            return 503, {"protocol_version": 2, "status": "refused", "code": "unavailable"}
        if doc is None or doc["tombstoned"] or doc["erased"]:
            return self._status_refused()
        cid = doc["relay_cid"]
        with self._control_conn() as c:
            row = self._compartment(c, cid) if cid else None
        if cid is None or row is None or not admits(scope, _OwnerOnly((cid,), row[1] == "personal")):
            return self._status_refused()
        if r.get("compartment_id") is not None and r.get("compartment_id") != cid:
            return self._status_refused()

        is_owner_or_admin = bool(claims.get("adm") is True or doc["owner_account"] == account)
        # S0b (design v0.2 section 3 G2/C1): the answer states the document's compartment with its catalog placement,
        # from the same catalog row the scope check above read, so the core can admit it for a matched Project.
        placement = {"id": cid, "label": str(row[3] or "")[:128], **_compartment_fields.wire_fields(row[1], row[2])}
        enriched = doc.get("enriched_by") or ""
        truncated = "truncated=true" in enriched or "-truncated" in enriched
        if doc["review_paused"] or doc["digestion_state"] == "quarantined":
            if not is_owner_or_admin:
                return self._status_refused()
            paused_body = {
                "protocol_version": 2,
                "status": "ok",
                "ref": ref,
                "digestion_state": doc["digestion_state"],
                "review_paused": bool(doc["review_paused"]),
                "quarantined": doc["digestion_state"] == "quarantined",
                "quarantine_reason": doc.get("quarantine_reason"),
                "derived_ref": doc.get("derived_ref"),
                "truncated": truncated,
                "sha256": doc["original_sha256"],
                "byte_length": doc["byte_length"],
                "media_type": doc["media_type"],
                "compartment": placement,
            }
            if doc.get("original_filename") is not None:
                paused_body["original_filename"] = doc["original_filename"]
            return 200, paused_body
        body = {
            "protocol_version": 2,
            "status": "ok",
            "ref": ref,
            "digestion_state": doc["digestion_state"],
            "derived_ref": doc.get("derived_ref"),
            "truncated": truncated,
            "sha256": doc["original_sha256"],
            "byte_length": doc["byte_length"],
            "media_type": doc["media_type"],
            "compartment": placement,
        }
        if doc.get("original_filename") is not None:
            body["original_filename"] = doc["original_filename"]
        if is_owner_or_admin:
            body["review_paused"] = False
            body["quarantined"] = False
        return 200, body

    @staticmethod
    def _resolve_not_found():
        return 404, {"protocol_version": 2, "status": "refused", "code": "not_found"}

    def documents_resolve(self, r):
        """POST /knowledge/documents/resolve (ATT-B3, DD-5 §5): under a read assertion and `sha256`,
        returns one live copy in a compartment the caller may read, or one uniform 404 not_found."""
        if not isinstance(r, dict):
            return 400, {"protocol_version": 2, "status": "refused", "code": "content_invalid"}
        if r.get("protocol_version") not in (None, 2):
            return 400, {"protocol_version": 2, "status": "refused", "code": "content_invalid"}
        sha256 = r.get("sha256")
        if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            return 400, {"protocol_version": 2, "status": "refused", "code": "content_invalid"}
        assertion = r.get("assertion")
        if not isinstance(assertion, str) or not assertion:
            return self._resolve_not_found()
        try:
            claims = self.guardian.verify(assertion)
            _W, scope, _basis, account, _groups, _shared = self.control.write_scope(claims)
        except Exception:
            return self._resolve_not_found()
        if self.doc_store is None:
            return self._resolve_not_found()
        try:
            rows = self.doc_store.documents_by_sha256(sha256)
        except Exception:
            return 503, {"protocol_version": 2, "status": "refused", "code": "unavailable"}
        is_admin = bool(claims.get("adm") is True)
        for row in rows:
            if row.get("tombstoned") or row.get("erased") or row.get("erasure_open"):
                continue
            if (row.get("review_paused") or row.get("digestion_state") == "quarantined") and not (is_admin or row.get("owner_account") == account):
                continue
            cid = self._resolve_doc_relay_cid(str(row["compartment_id"]))
            with self._control_conn() as c:
                comp_row = self._compartment(c, cid) if cid else None
            if cid is None or comp_row is None or not admits(scope, _OwnerOnly((cid,), comp_row[1] == "personal")):
                continue
            body = {
                "protocol_version": 2,
                "status": "ok",
                "ref": row["ref"],
                "compartment_id": cid,
                "sha256": row["content_sha256"],
                "byte_length": int(row["byte_length"]),
                "media_type": row["media_type"],
            }
            if row.get("original_filename") is not None:
                body["original_filename"] = row["original_filename"]
            return 200, body
        return self._resolve_not_found()

class _SqliteState:
    """The kf target's proposal state: write_proposals and write_jti beside the relay's lifecycle store (SQLite), and
    the Control hash chain as the write ledger; the statements as they were before N4 (governor_native.PgState is the
    native target's twin)."""

    # E854: the stored implicit basis of a proposal row written before basis_kind existed, exactly as the Governor
    # inferred it then (from the stored task project, else kf:shared for a base target, else personal). The native
    # target's proposed migration 0024_governor_basis_kind backfills its rows with the same rule.
    LEGACY_BASIS = ("CASE WHEN project IS NOT NULL AND project<>'' THEN 'task' WHEN target_kind='base' THEN 'shared' "
                    "ELSE 'personal' END")

    def __init__(self, control):
        self.control = control
        with control.connect() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS write_proposals(id TEXT PRIMARY KEY, sub TEXT, account TEXT, op TEXT,
              kf_preview_id TEXT, kf_path TEXT, kf_path_sha256 TEXT, content_sha256 TEXT, byte_length INTEGER,
              target_cid TEXT, target_kind TEXT, actor TEXT, project TEXT, task TEXT, expected_revision TEXT,
              revision_of_ref TEXT, basis_json TEXT, digest TEXT, generation INTEGER, created INTEGER,
              expires INTEGER, status TEXT, committed INTEGER, result_json TEXT, basis_kind TEXT);
            CREATE TABLE IF NOT EXISTS write_jti(jti TEXT PRIMARY KEY, exp INTEGER);
            """)
            # A store created before E854 gains the column once, in one transaction with its backfill.
            c.execute("BEGIN IMMEDIATE")
            if "basis_kind" not in [r[1] for r in c.execute("PRAGMA table_info(write_proposals)")]:
                c.execute("ALTER TABLE write_proposals ADD COLUMN basis_kind TEXT")
            c.execute("UPDATE write_proposals SET basis_kind=" + self.LEGACY_BASIS + " WHERE basis_kind IS NULL")

    def claim_jti(self, jti, exp, now):
        try:
            with self.control.connect() as c:
                c.execute("BEGIN IMMEDIATE")
                c.execute("DELETE FROM write_jti WHERE exp+10<?", (now,))
                c.execute("INSERT INTO write_jti(jti,exp) VALUES(?,?)", (jti, exp))
        except sqlite3.IntegrityError:
            return False
        except (sqlite3.Error, OSError):
            raise AuditUnavailable() from None
        return True

    def open_counts(self, account, now):
        with self.control.connect() as c:
            mine = c.execute("SELECT count(*) FROM write_proposals WHERE account=? AND status='open' AND expires>?",
                             (account, now)).fetchone()[0]
            total = c.execute("SELECT count(*) FROM write_proposals WHERE status='open' AND expires>?", (now,)).fetchone()[0]
        return mine, total

    def insert_proposal(self, v, event):
        with self.control.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("INSERT INTO write_proposals(id,sub,account,op,kf_preview_id,kf_path,kf_path_sha256,"
                      "content_sha256,byte_length,target_cid,target_kind,actor,project,task,expected_revision,"
                      "revision_of_ref,basis_json,digest,generation,created,expires,status,basis_kind) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'open',?)",
                      (v["id"], v["sub"], v["account"], v["op"], v["kf_preview_id"], v["kf_path"], v["kf_path_sha256"],
                       v["content_sha256"], v["byte_length"], v["target_cid"], v["target_kind"], v["actor"], v["project"],
                       v["task"], v["expected_revision"], v["revision_of_ref"], v["basis_json"], v["digest"],
                       v["generation"], v["created"], v["expires"], v["basis_kind"]))
            self.control.write_event(event, c)

    def load(self, pid):
        with self.control.connect() as c:
            c.row_factory = sqlite3.Row
            row = c.execute("SELECT * FROM write_proposals WHERE id=?", (pid,)).fetchone()
        return dict(row) if row is not None else None

    def set_digest(self, pid, digest, event):
        with self.control.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("UPDATE write_proposals SET digest=? WHERE id=?", (digest, pid))
            self.control.write_event(event, c)

    def daily_commits(self, account, day):
        with self.control.connect() as c:
            return c.execute("SELECT count(*) FROM write_proposals WHERE account=? AND status='committed' AND committed>=?",
                             (account, day)).fetchone()[0]

    def close(self, pid, status):
        try:
            with self.control.connect() as c:
                c.execute("UPDATE write_proposals SET status=? WHERE id=? AND status='open'", (status, pid))
        except (sqlite3.Error, OSError):
            pass

    def commit_proposal(self, pid, committed, result, event):
        with self.control.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute(
                "UPDATE write_proposals SET status='committed',committed=?,result_json=? WHERE id=?",
                (committed, json.dumps(result, separators=(",", ":")), pid),
            )
            self.control.write_event(event, c)

    def write_event(self, event, c=None):
        return self.control.write_event(event, c)


def _front_matter(path, data):
    """The front matter of a stored note's bytes, as the driver's mapping reads it (no content leaves here)."""
    try:
        return split_frontmatter(data.decode("utf-8"))[0]
    except (AttributeError, UnicodeDecodeError):
        return {}


class _OwnerOnly(tuple):
    """A minimal row for security.admits: row[0] is the compartment, `owner_only` its release flag."""

    def __new__(cls, row, owner_only):
        self = super().__new__(cls, row)
        self.owner_only = bool(owner_only)
        return self
