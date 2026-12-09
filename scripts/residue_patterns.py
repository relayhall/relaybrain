"""Residue classes shared by the N8 publication gate and the DEV PostgreSQL candidate validator.

The tree must not name the deployment it runs in: no private network address, no real domain, no home or
estate path, no operator account. This module holds the GENERIC classes, which name no deployment:

- private IPv4 (RFC 1918) literals, checked by the callers against their own value-scoped fixture allowances;
- domain names under a real top-level domain that are neither a reserved placeholder (example.com/.org/.net,
  .example, .test, .invalid, .localhost) nor a public vendor domain the tree cites on purpose (licence and
  package URLs);
- home and estate paths (/home/<name>, /srv/<name>, a Windows or WSL user/data drive path, /Users/<name>) other
  than the placeholders below.

The DEPLOYMENT-SPECIFIC pattern set (the estate's own hosts, domains, paths and operator account names) is
deliberately NOT in this tree: a published scanner must not disclose the strings it guards. It loads from, in
precedence order:

  1. RELAYBRAIN_RESIDUE_PATTERNS       env var, a JSON list of [pattern, label] pairs
  2. RELAYBRAIN_RESIDUE_PATTERNS_FILE  path to a JSON file of the same shape (for example a CI secret file)
  3. .residue-patterns.local.json      untracked file at the repository root (ignored by .gitignore)

A configured set that is not exactly a non-empty JSON list of [pattern, label] string pairs with compilable
patterns is refused (fail closed). When no set is configured the generic classes still run and the callers say
plainly that the deployment set was NOT loaded, unless RELAYBRAIN_RESIDUE_PATTERNS_REQUIRED=1, which makes an
absent or empty set a failure (for CI, where an unset secret expands to an empty string).
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

ENV_PATTERNS = "RELAYBRAIN_RESIDUE_PATTERNS"
ENV_PATTERNS_FILE = "RELAYBRAIN_RESIDUE_PATTERNS_FILE"
ENV_REQUIRED = "RELAYBRAIN_RESIDUE_PATTERNS_REQUIRED"
LOCAL_PATTERNS_NAME = ".residue-patterns.local.json"
NOT_LOADED = "NOT LOADED: generic classes only (set RELAYBRAIN_RESIDUE_PATTERNS or RELAYBRAIN_RESIDUE_PATTERNS_FILE)"

# Top-level domains a real deployment host or domain is likely to use. Deliberately absent, because code reads the
# same shape as attribute access (`conn.info`, `self.app`, `setup.sh`, `x.co`, `self.me`): info, app, sh, co, me.
# The deployment set covers a real name under one of those.
DOMAIN_TLDS = (
    "com", "net", "org", "eu", "uk", "io", "dev", "ai", "cloud", "tech", "online", "site", "xyz", "biz",
    "de", "pl", "fr", "nl", "us", "lan", "home", "internal", "corp", "local", "arpa",
)
# A name may follow "_" and may be followed by "-" or "(" (the pre-class rule caught those contexts too). Not a name:
# a "-" that continues into a longer dotted token (a file name such as `compose.dev-pg.yml`). Only the code calls
# `<identifier>.home(` and `<identifier>.local(` (Path.home(), threading.local()) are skipped, by disallowed_domains.
DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+(?:" + "|".join(DOMAIN_TLDS) + r"))"
    r"(?![A-Za-z0-9_]|\.[A-Za-z0-9]|-[A-Za-z0-9-]*\.[A-Za-z0-9])",
    re.IGNORECASE,
)
CODE_CALL_TLDS = frozenset({"home", "local"})
# Reserved names (RFC 2606 / RFC 6761) a document or fixture uses in place of a real one.
PLACEHOLDER_DOMAIN_SUFFIXES = (
    "example.com", "example.org", "example.net", ".example", ".test", ".invalid", ".localhost",
)
# Synthetic in-test names under a private-use TLD, listed exactly (never as a suffix).
PLACEHOLDER_HOSTS = frozenset({"embed.local", "pg.internal", "host.docker.internal"})
# Public vendor domains the tree cites on purpose (licence texts, package indexes, schema and spec URLs). A name
# passes when it IS one of these or ends in "." + one of these.
VENDOR_DOMAINS = frozenset({
    "alpinelinux.org", "apache.org", "cyclonedx.org", "debian.org", "fsf.org", "ghcr.io", "github.com", "githubusercontent.com", "gnu.org", "google.dev",
    "json-schema.org", "k8s.io", "kernel.org", "man7.org", "ntp.org", "openxmlformats.org", "opensource.org", "pypi.org",
    "python.org", "w3.org", "x.org",
})

HOME_PATH_RE = re.compile(r"(?<![A-Za-z0-9_.-])/home/([A-Za-z0-9][A-Za-z0-9._-]*)")
ESTATE_PATH_RE = re.compile(r"(?<![A-Za-z0-9_.-])/srv/([A-Za-z0-9][A-Za-z0-9._-]*)")
USER_DRIVE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:[A-Za-z]:[\\/]+(?:Users|Data)[\\/]|/mnt/[a-z]/(?:Users|Data)/|/Users/[A-Za-z0-9])"
)
# Placeholder names the docs and tests use for a home or estate directory.
PLACEHOLDER_HOMES = frozenset({"operator", "someone", "user", "example", "rbclockd"})
PLACEHOLDER_ESTATES = frozenset({"example", "relaybrain"})


def domain_is_allowed(name: str) -> bool:
    lowered = name.lower().rstrip(".")
    if lowered in PLACEHOLDER_HOSTS:
        return True
    if any(lowered == suffix.lstrip(".") or lowered.endswith(suffix if suffix.startswith(".") else "." + suffix)
           for suffix in PLACEHOLDER_DOMAIN_SUFFIXES):
        return True
    return any(lowered == vendor or lowered.endswith("." + vendor) for vendor in VENDOR_DOMAINS)


def _is_code_call(line: str, match: re.Match[str]) -> bool:
    name = match.group(1)
    return (line[match.end():match.end() + 1] == "(" and name.count(".") == 1
            and name.rsplit(".", 1)[1].lower() in CODE_CALL_TLDS)


def disallowed_domains(line: str) -> list[str]:
    return [m.group(1) for m in DOMAIN_RE.finditer(line)
            if not domain_is_allowed(m.group(1)) and not _is_code_call(line, m)]


def disallowed_paths(line: str) -> list[tuple[str, str]]:
    """(label, token) for every home, estate or user-drive path on the line that is not a placeholder."""
    found: list[tuple[str, str]] = []
    for m in HOME_PATH_RE.finditer(line):
        if m.group(1).rstrip(".") not in PLACEHOLDER_HOMES:
            found.append(("home path", m.group(0)))
    for m in ESTATE_PATH_RE.finditer(line):
        if m.group(1).rstrip(".") not in PLACEHOLDER_ESTATES:
            found.append(("estate path", m.group(0)))
    for m in USER_DRIVE_PATH_RE.finditer(line):
        found.append(("user drive path", m.group(0)))
    return found


class DeploymentPatternsRefused(ValueError):
    pass


def deployment_set_required() -> bool:
    """RELAYBRAIN_RESIDUE_PATTERNS_REQUIRED=1 (CI) makes an absent or EMPTY set a failure: a forge secret that was
    never set expands to an empty string, which would otherwise read as "not configured". Unset, empty or "0" = off;
    any other value is refused rather than guessed."""
    value = os.environ.get(ENV_REQUIRED, "")
    if value in ("", "0"):
        return False
    if value == "1":
        return True
    raise DeploymentPatternsRefused(f"{ENV_REQUIRED} must be 1 or 0")


def load_deployment_patterns(root: Path) -> tuple[list[tuple[re.Pattern[str], str]], str]:
    """Return (patterns, source). source is "env", the file path, or NOT_LOADED. A malformed set is refused, and so
    is an absent or empty one when deployment_set_required()."""
    required = deployment_set_required()
    raw: str | None = None
    source = NOT_LOADED
    if os.environ.get(ENV_PATTERNS):
        raw = os.environ[ENV_PATTERNS]
        source = "env " + ENV_PATTERNS
    else:
        candidates: list[Path] = []
        if os.environ.get(ENV_PATTERNS_FILE):
            explicit = Path(os.environ[ENV_PATTERNS_FILE])
            if not explicit.is_file():
                raise DeploymentPatternsRefused(f"{ENV_PATTERNS_FILE} is set but names no readable file")
            candidates.append(explicit)
        candidates.append(Path(root) / LOCAL_PATTERNS_NAME)
        for candidate in candidates:
            if candidate.is_file():
                raw = candidate.read_text(encoding="utf-8")
                source = "file " + (ENV_PATTERNS_FILE if candidate is not candidates[-1] else LOCAL_PATTERNS_NAME)
                break
    if raw is None:
        if required:
            raise DeploymentPatternsRefused(
                f"{ENV_REQUIRED}=1 but no deployment pattern set was supplied ({ENV_PATTERNS} and "
                f"{ENV_PATTERNS_FILE} are unset or empty)"
            )
        return [], NOT_LOADED
    try:
        entries = json.loads(raw)
    except ValueError:
        raise DeploymentPatternsRefused("deployment pattern set is not JSON") from None
    if not isinstance(entries, list) or not entries:
        raise DeploymentPatternsRefused("deployment pattern set must be a non-empty JSON list of [pattern, label] pairs")
    patterns: list[tuple[re.Pattern[str], str]] = []
    for index, entry in enumerate(entries):
        if (not isinstance(entry, list) or len(entry) != 2 or not all(isinstance(v, str) and v for v in entry)):
            raise DeploymentPatternsRefused(f"deployment pattern set entry {index} is not a [pattern, label] string pair")
        try:
            patterns.append((re.compile(entry[0]), entry[1]))
        except re.error:
            raise DeploymentPatternsRefused(f"deployment pattern set entry {index} does not compile") from None
    return patterns, source
