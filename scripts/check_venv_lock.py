"""Compare the running interpreter's installed distributions with the lock (requirements-ci.txt).

Run it with the venv's own interpreter, from a checkout of the exact commit the venv was built from:

    <venv>/bin/python scripts/check_venv_lock.py [requirements-ci.txt] [--self-version VER]

Equal means: every locked name is installed at exactly its locked version, and nothing else is installed
except `relaybrain` itself (the wheel built from that commit). Names are compared after PEP 503
normalisation, extras are ignored. When --self-version is given, `relaybrain` must also be installed at
that exact version. Prints one JSON object; exit 0 only when equal.
"""
import argparse
import importlib.metadata
import json
import re
import sys
from pathlib import Path

LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?==([^\s;]+)")
SELF = "relaybrain"


def normalise(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def locked(text):
    out = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = LINE.match(line)
        if match is None:
            raise ValueError("unparsable lock line: " + line.split(" ", 1)[0])
        name = normalise(match.group(1))
        if name in out:
            raise ValueError("duplicate lock entry: " + name)
        out[name] = match.group(3)
    return out


def installed(distributions):
    out = {}
    for dist in distributions:
        name = normalise(dist.metadata["Name"])
        if name in out:
            raise ValueError("duplicate installed distribution: " + name)
        out[name] = dist.version
    return out


def compare(lock, present, *, self_version=None):
    missing = sorted(n for n in lock if n not in present)
    mismatched = sorted(f"{n}: locked {lock[n]}, installed {present[n]}" for n in lock if n in present and present[n] != lock[n])
    extra = sorted(f"{n}=={present[n]}" for n in present if n not in lock and n != SELF)
    installed_self = present.get(SELF)
    equal = not (missing or mismatched or extra)
    report = {"equal": equal, "locked": len(lock), "installed": len(present),
              "missing": missing, "mismatched": mismatched, "extra": extra, "self": installed_self}
    if self_version is not None:
        self_matches = installed_self == self_version
        report["expected_self"] = self_version
        report["self_matches"] = self_matches
        report["equal"] = equal and self_matches
    return report


def main(argv):
    parser = argparse.ArgumentParser(description="Verify installed venv matches requirements lock.")
    parser.add_argument("lockfile", nargs="?", default="requirements-ci.txt")
    parser.add_argument("--self-version", help="Expected installed version of relaybrain.")
    args = parser.parse_args(argv)
    report = compare(locked(Path(args.lockfile).read_text("utf-8")),
                     installed(importlib.metadata.distributions()),
                     self_version=args.self_version)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["equal"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
