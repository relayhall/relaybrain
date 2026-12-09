"""Reproduce the calibration of the Governor's secret pre-scan (C.11 as amended by E140; docs/governor.md).

  synthetic        seeded random tokens of each shape, each pasted in every CONTEXT (alone in a sentence, after
                   a key, in a path, in a URL) -> the share the pre-scan refuses (its recall) and, in brackets,
                   how many draws the 50384da pre-scan refuses ALONE that this one passes in the context, at the
                   module's ENTROPY_MARGIN and MIXING_RATIO, or over a grid of both with --sweep. A last line per
                   grid point checks constraint (i): it lists every (shape, context) refused less often than
                   the 50384da pre-scan refused the shape alone (below_50384da, "none" when (i) holds) and,
                   apart, those in the declared limit (declared_limit, DECLARED).
  scan ROOT...     walks each ROOT for *.md notes, drops a leading frontmatter block (Governor content never
                   carries one), runs the pre-scan over the title and the body, and prints COUNTS ONLY: per
                   ROOT and per rule. No note name, no path below ROOT and no matched value is printed. Read-only.

Run from the repository root: PYTHONPATH=src python scripts/secret_prescan_calibration.py synthetic [--sweep]
or ... scan ROOT [ROOT ...] [--sweep]. Against an older tree without `secret_rule` it reports one class,
"refused" (that is how the before/after counts in docs/governor.md were taken from one script).
"""
import argparse
import collections
import os
import random
import re
import string
import sys

import relaybrain.governor as governor

SEED = 20261012
ALNUM = string.ascii_letters + string.digits
BASE36 = string.ascii_lowercase + string.digits
UPPER36 = string.ascii_uppercase + string.digits
BASE32 = string.ascii_uppercase + "234567"
SHAPES = {
    "alnum32": (ALNUM, 32, ""), "alnum36": (ALNUM, 36, ""), "alnum40": (ALNUM, 40, ""),
    "alnum64": (ALNUM, 64, ""), "b64url32": (ALNUM + "-_", 32, ""), "b64url43": (ALNUM + "-_", 43, ""),
    "b64url64": (ALNUM + "-_", 64, ""), "b64std40": (ALNUM + "+/", 40, ""), "b64std44": (ALNUM + "+/", 43, "="),
    "b64std88": (ALNUM + "+/", 86, "=="), "base36_32": (BASE36, 32, ""), "base36_40": (BASE36, 40, ""),
    "hex64": ("0123456789abcdef", 64, ""),
    # r5: the single-case shapes at 40, 52 and 64 characters (base36 in both cases, base32, letters alone)
    "base36_52": (BASE36, 52, ""), "base36_64": (BASE36, 64, ""), "upper36_40": (UPPER36, 40, ""),
    "upper36_52": (UPPER36, 52, ""), "upper36_64": (UPPER36, 64, ""), "base32_32": (BASE32, 32, ""),
    "base32_40": (BASE32, 40, ""), "base32_52": (BASE32, 52, ""), "base32_64": (BASE32, 64, ""),
    "lower26_40": (string.ascii_lowercase, 40, ""), "lower26_64": (string.ascii_lowercase, 64, ""),
}
SWEEP = [(m, r) for m in (0.3, 0.4, 0.5) for r in (0.0, 0.45, 0.50, 0.56, 0.60, 0.65)]
# r6 (E140 final): the contexts a token is pasted in. Constraint (i) holds in each against the 50384da pre-scan's
# recall on the same draws ALONE: a context never makes a token pass more often than 50384da passed it alone. In a
# path 50384da's own recall is higher than alone only because the path's characters, joined to the token in one
# run, lift the run above 4.5 bits (the mechanism of its false positives on paths); that in-context recall is
# printed, not used as the bar.
CONTEXTS = {"alone": "the value %s here", "key=": "secret=%s", "Key=": "Secret=%s", "KEY=": "SESSION_SECRET=%s",
            "path": "see Docs/Keys/%s.txt", "lower-path": "see docs/keys/%s.txt",
            "url": "see https://forge.example.org/api/v1/%s?x=1"}
# The declared limit (docs/governor.md): a MIXED-CASE token in a lower-case path or a URL path is judged with the
# path around it (case is judged per run, and a mixed-case run is left to the test over the whole piece, where the
# path dilutes its case mixing). Those pairs are measured and listed apart; every other pair is constrained.
DECLARED = ("lower-path", "url")
_FRONTMATTER = re.compile(r"\A﻿?---[ \t]*\r?\n(.*?\r?\n)---[ \t]*(?:\r?\n|\Z)", re.S)
_TITLE = re.compile(r"^title:[ \t]*(.*?)[ \t]*\r?$", re.M)
# The 50384da pre-scan, verbatim (its four shape rules are unchanged in this module; its run rule is here).
_BASE_RUNS = (re.compile(r"[A-Za-z0-9_-]{40,}"), re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"))


def base_refuses(text):
    if (governor._PEM.search(text) or governor._JWT.search(text) or governor._KF_CREDENTIAL.search(text)
            or governor._BEARER.search(text)):
        return True
    return any(governor._entropy(m.group(0)) > 4.5 for rx in _BASE_RUNS for m in rx.finditer(text))


def rule_of(text):
    if hasattr(governor, "secret_rule"):
        return governor.secret_rule(text)
    return "refused" if governor.secret_suspect(text) else None


def current():
    return getattr(governor, "ENTROPY_MARGIN", None), getattr(governor, "MIXING_RATIO", None)


def settings(margin, ratio):
    if margin is not None:
        governor.ENTROPY_MARGIN, governor.MIXING_RATIO = margin, ratio


def set_floor(n):
    """The candidate floor is compiled into the run pattern: recompile it with the floor."""
    governor.CANDIDATE_FLOOR = n
    governor._CANDIDATE = re.compile(governor._CANDIDATE.pattern.split("{")[0] + "{%d,}" % n)


def label(margin, ratio):
    return "margin=%s mixing_ratio=%s" % tuple("n/a" if x is None else "%.2f" % x for x in (margin, ratio))


def mixed_case_shape(name):
    alphabet = SHAPES[name][0]
    return any(c.islower() for c in alphabet) and any(c.isupper() for c in alphabet)


def synthetic(n, sweep):
    tokens = {}
    for i, (name, (alphabet, length, pad)) in enumerate(SHAPES.items()):
        rng = random.Random(SEED + i)
        tokens[name] = ["".join(rng.choice(alphabet) for _ in range(length)) + pad for _ in range(n)]
    base = {name: [base_refuses(CONTEXTS["alone"] % t) for t in toks] for name, toks in tokens.items()}
    keep = current()
    grid = SWEEP if sweep else [keep]
    print("synthetic recall: %d seeded draws per shape (seed %d), each in every context; shape=recall(draws the "
          "50384da pre-scan refuses ALONE and this one passes in the context)" % (n, SEED))
    print("contexts: %s" % "; ".join("%s %r" % kv for kv in CONTEXTS.items()))
    print("50384da alone  %s" % " ".join("%s=%.4f" % (name, sum(v) / n) for name, v in base.items()))
    for ctx, fmt in CONTEXTS.items():
        if ctx != "alone":
            print("50384da in context %s (printed, not the bar)  %s" % (ctx, " ".join(
                "%s=%.4f" % (name, sum(base_refuses(fmt % t) for t in toks) / n) for name, toks in tokens.items())))
    for margin, ratio in grid:
        settings(margin, ratio)
        below, declared = [], []
        for ctx, fmt in CONTEXTS.items():
            row = []
            for name, toks in tokens.items():
                got = [rule_of(fmt % t) is not None for t in toks]
                row.append("%s=%.4f(%d)" % (name, sum(got) / n, sum(b and not g for b, g in zip(base[name], got))))
                if sum(got) < sum(base[name]):
                    held = ctx in DECLARED and mixed_case_shape(name)
                    (declared if held else below).append("%s@%s" % (name, ctx))
            print("%s %s  %s" % (label(margin, ratio), ctx, " ".join(row)))
        print("%s  constraint_i below_50384da=%s declared_limit=%s" % (
            label(margin, ratio), ",".join(below) or "none", ",".join(declared) or "none"))
    settings(*keep)


def notes(root):
    for directory, _dirs, files in os.walk(root):
        for name in files:
            if name.endswith(".md"):
                yield os.path.join(directory, name)


def split(raw):
    m = _FRONTMATTER.match(raw)
    if not m:
        return "", raw
    title = _TITLE.search(m.group(1))
    return (title.group(1).strip("\"'") if title else ""), raw[m.end():]


def scan(roots, sweep):
    keep = current()
    grid = SWEEP if sweep else [keep]
    for root in roots:
        texts, unreadable = [], 0
        for path in notes(root):
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    texts.append(split(handle.read()))
            except OSError:
                unreadable += 1
        for margin, ratio in grid:
            settings(margin, ratio)
            rules = collections.Counter()
            for title, body in texts:
                rule = rule_of(title) or rule_of(body)
                if rule:
                    rules[rule] += 1
            refused = sum(rules.values())
            print("root=%s notes=%d unreadable=%d %s refused=%d (%.1f%%) by rule: %s" % (
                os.path.basename(os.path.normpath(root)), len(texts), unreadable, label(margin, ratio), refused,
                100.0 * refused / max(1, len(texts)), ", ".join("%s %d" % kv for kv in sorted(rules.items())) or "none"))
    settings(*keep)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("mode", choices=("synthetic", "scan"))
    parser.add_argument("roots", nargs="*")
    parser.add_argument("--sweep", action="store_true", help="the grid of margins and mixing ratios")
    parser.add_argument("-n", type=int, default=5000, help="synthetic draws per shape")
    parser.add_argument("--floor", type=int, help="measure with another candidate floor (default: the module's)")
    args = parser.parse_args(argv)
    if (args.sweep or args.floor) and not hasattr(governor, "MIXING_RATIO"):
        parser.error("--sweep and --floor need a tree with the r5 pre-scan (MIXING_RATIO)")
    if args.floor:
        shipped = governor.CANDIDATE_FLOOR
        set_floor(args.floor)
        print("candidate floor %d (the module's is %d)" % (args.floor, shipped))
    if args.mode == "synthetic":
        synthetic(args.n, args.sweep)
    elif not args.roots:
        parser.error("scan needs at least one ROOT")
    else:
        scan(args.roots, args.sweep)




def calibrate_document_prescan() -> dict[str, object]:
    """Calibrate digest_prescan.secret_rule on extracted PDF/DOCX/OCR-like text fixtures (DD-4, design §7.5, §17.2)."""
    from relaybrain import digest_prescan

    benign_extracted = [
        ("pdf-architecture-spec", "RelayBrain Native Store Architecture\nSection 6.1 Shared CAS writer uses sha256/<aa>/<bb>/<digest>.\nCommitments are 64 hex chars ONLY when labelled as sha256 digests in prose, e.g. sha256: " + "ab" * 32),
        ("pdf-financial-table", "Quarterly Budget Summary\nAccount ID: 3f9c2a71-8d4e-4b6a-9c05-7e1d2b8a6f40\nTotal EUR: 14,250.00\nInvoice Reference: INV-2026-1109"),
        ("docx-runbook", "Operator Runbook\n1. Run relaybrain-pg-migrate verify.\n2. Confirm /healthz returns 200 and lifecycle checkpoint is fresh.\n3. Inspect journalctl -u relaybrain-digest.service."),
        ("docx-meeting-minutes", "Steering Decisions 10 Nov 2026\nApproved forward migration proposal review workflow and batch CI runs."),
        ("ocr-scanned-letter", "Dear Customer,\nYour shipment #RB-99481204 arrived at Warsaw Hub on 2026-11-08 at 14:22 UTC.\nRegards,\nLogistics Team"),
        ("ocr-noisy-receipt", "RECEIPT #004918  DATE 2026/11/09\nITEM 1  SSD NVME 2TB   189.00\nVAT 23%                43.47\nTOTAL                 232.47"),
        ("markdown-readme", "# Document Door\nSupports PDF, DOCX, PNG, JPEG, WebP, GIF, Markdown, and plain text up to 16 MiB."),
    ]
    positive_secrets = [
        ("pem-key", "Extracted appendix:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n"),
        ("bearer-header", "Curl snippet:\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz123456\n"),
        ("rh-live-cred", "Config leak:\nrh_live_abcdef.ABCDEFGHIJKLMNOPQRSTUVWXYZ012345\n"),
        ("high-entropy-token", "Env dump:\napi_secret = aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hJ3lN6qS9u\n"),
        ("aws-access-key", "Env dump:\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"),
        ("github-token-low-entropy", "Config leak:\nghp_" + "a" * 36 + "\n"),
    ]

    fp_names = [name for name, text in benign_extracted if digest_prescan.secret_rule(text) is not None]
    fn_names = [name for name, text in positive_secrets if digest_prescan.secret_rule(text) is None]
    return {
        "benign_fixtures": len(benign_extracted),
        "false_positives": len(fp_names),
        "false_positive_names": fp_names,
        "false_positive_rate": round(len(fp_names) / len(benign_extracted), 4),
        "secret_fixtures": len(positive_secrets),
        "secret_misses": len(fn_names),
        "secret_miss_names": fn_names,
    }


if __name__ == "__main__":
    sys.exit(main())
