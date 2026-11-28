"""Compare the running interpreter's installed distributions with the lock (requirements-ci.txt).

Run it with the venv's own interpreter, from a checkout of the exact commit the venv was built from:

    <venv>/bin/python scripts/check_venv_lock.py [requirements-ci.txt]

Equal means: every locked name is installed at exactly its locked version, and nothing else is installed
except `relaybrain` itself (the wheel built from that commit). Names are compared after PEP 503
normalisation, extras are ignored. Prints one JSON object; exit 0 only when equal.
"""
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


def compare(lock, present):
    missing = sorted(n for n in lock if n not in present)
    mismatched = sorted(f"{n}: locked {lock[n]}, installed {present[n]}" for n in lock if n in present and present[n] != lock[n])
    extra = sorted(f"{n}=={present[n]}" for n in present if n not in lock and n != SELF)
    return {"equal": not (missing or mismatched or extra), "locked": len(lock), "installed": len(present),
            "missing": missing, "mismatched": mismatched, "extra": extra, "self": present.get(SELF)}


def main(argv):
    path = Path(argv[0]) if argv else Path("requirements-ci.txt")
    report = compare(locked(path.read_text("utf-8")), installed(importlib.metadata.distributions()))
    print(json.dumps(report, sort_keys=True))
    return 0 if report["equal"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
