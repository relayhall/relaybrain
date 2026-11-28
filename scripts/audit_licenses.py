"""Fail closed on missing, unknown or changed installed dependency metadata.

`allowed_licenses` is the general rule. `licence_exceptions` (design C4) admits a NAMED distribution at a
NAMED version under one licence outside that list, and nothing else: the installed version, the declared
licence metadata and the sha256 of every listed licence file must all match the entry. An exception never
widens `allowed_licenses`, so the same licence on any other distribution, or on another version of the
excepted one, still fails.
"""
import importlib.metadata
import hashlib
import json
from pathlib import Path

EXCEPTION_KEYS = {"version", "license", "files", "basis"}


def _check_exceptions(policy):
    exceptions = policy.get("licence_exceptions", {})
    if type(exceptions) is not dict:
        raise ValueError("licence_exceptions must be an object")
    for name, entry in exceptions.items():
        if type(entry) is not dict or set(entry) != EXCEPTION_KEYS:
            raise ValueError("licence exception shape: " + name)
        if entry["license"] in policy["allowed_licenses"]:
            raise ValueError("licence exception for an allowed licence: " + name)
        if policy["distributions"].get(name) != entry["version"]:
            raise ValueError("licence exception for an unlocked distribution/version: " + name)
        if name in policy.get("metadata_overrides", {}):
            raise ValueError("licence exception and metadata override for one distribution: " + name)
        if not entry["files"] or not all(type(f) is dict and set(f) == {"path", "sha256"} for f in entry["files"]):
            raise ValueError("licence exception needs licence file evidence: " + name)
    return exceptions


def _excepted(dist, name, entry):
    if dist.version != entry["version"]:
        raise ValueError("licence exception version mismatch: " + name)
    for evidence in entry["files"]:
        if hashlib.sha256(dist.locate_file(evidence["path"]).read_bytes()).hexdigest() != evidence["sha256"]:
            raise ValueError("changed excepted licence file: " + name)
    expression = dist.metadata.get("License-Expression", "").strip()
    explicit = dist.metadata.get("License", "").strip()
    declared = expression or explicit
    if declared != entry["license"] or (expression and explicit and expression != explicit):
        raise ValueError("excepted licence metadata mismatch: " + name)
    return {"name": name, "version": dist.version, "license": entry["license"], "licence_exception": True}


def audit(distributions, policy):
    expected = policy["distributions"]
    exceptions = _check_exceptions(policy)
    seen = set()
    records = []
    for dist in distributions:
        name = dist.metadata["Name"].lower().replace("_", "-")
        if name in seen:
            raise ValueError("duplicate distribution: " + name)
        seen.add(name)
        if expected.get(name) != dist.version:
            raise ValueError("unreviewed distribution/version: " + name)
        if name in exceptions:
            records.append(_excepted(dist, name, exceptions[name]))
            continue
        expression = dist.metadata.get("License-Expression", "").strip()
        classifiers = dist.metadata.get_all("Classifier", [])
        explicit_license = dist.metadata.get("License", "").strip()
        override = policy.get("metadata_overrides", {}).get(name)
        if override:
            if override["version"] != dist.version or hashlib.sha256(explicit_license.encode()).hexdigest() != override["field_sha256"]:
                raise ValueError("changed reviewed licence metadata: " + name)
            for evidence in override["files"]:
                if hashlib.sha256(dist.locate_file(evidence["path"]).read_bytes()).hexdigest() != evidence["sha256"]:
                    raise ValueError("changed reviewed licence file: " + name)
            if expression and expression != override["license"]:
                raise ValueError("conflicting reviewed licence expression: " + name)
            explicit_license = override["license"]
            expression = override["license"]
        if explicit_license and explicit_license not in policy["allowed_licenses"]:
            raise ValueError("unreviewed or conflicting licence field: " + name)
        if expression and explicit_license and expression != explicit_license:
            raise ValueError("conflicting licence expression: " + name)
        if not expression:
            if "License :: OSI Approved :: MIT License" in classifiers:
                expression = "MIT"
            elif explicit_license in policy["allowed_licenses"]:
                expression = explicit_license
        if expression not in policy["allowed_licenses"]:
            raise ValueError("unreviewed or missing licence: " + name)
        records.append({"name": name, "version": dist.version, "license": expression})
    if seen != set(expected):
        raise ValueError("locked distribution missing")
    return sorted(records, key=lambda item: item["name"])


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Fail-closed dependency licence audit")
    parser.add_argument("--policy", default="dependency-policy.json", help="Path to dependency policy JSON")
    args = parser.parse_args()
    policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
    print(json.dumps({"schema_version": 1, "packages": audit(importlib.metadata.distributions(), policy)}, indent=2))
