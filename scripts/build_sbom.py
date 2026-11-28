"""Emit a CycloneDX 1.6 inventory from the same fail-closed licence audit.

Besides every audited distribution, the SBOM lists the native libraries a wheel bundles (design C4):
psycopg-binary ships libpq and its dependencies under `psycopg_binary.libs/`, which the licence audit
cannot see because they carry no Python metadata. They are read from the installed distribution's
RECORD, each with its sha256, and marked as bundled in that wheel. When `--review` is supplied (design N8),
each bundled native library's sha256 is verified against `deployment/sbom/native-libraries-review.json`
and its reviewed SPDX licence and upstream project are recorded on the component.
"""
import hashlib
import importlib.metadata
import json
from pathlib import Path
from audit_licenses import audit

BUNDLING = {
    "psycopg-binary": "psycopg_binary.libs/",
    "pillow": "pillow.libs/",
    "lxml": "lxml.libs/",
    "pypdfium2": "pypdfium2_raw/",
}


def _license_choice(lic_str):
    if " OR " in lic_str or " AND " in lic_str:
        return [{"expression": lic_str}]
    return [{"license": {"id": lic_str}}]


def component(item):
    properties = [
        {
            "name": "relaybrain:dependency-purpose",
            "value": "build" if item["name"] in {"pip", "setuptools", "wheel"} else "runtime",
        }
    ]
    if item.get("licence_exception"):
        properties.append(
            {
                "name": "relaybrain:licence-exception",
                "value": "dependency-policy.json licence_exceptions (design C4): unmodified, pinned with hashes",
            }
        )
    return {
        "type": "library",
        "bom-ref": "pkg:pypi/" + item["name"] + "@" + item["version"],
        "name": item["name"],
        "version": item["version"],
        "purl": "pkg:pypi/" + item["name"] + "@" + item["version"],
        "licenses": _license_choice(item["license"]),
        "properties": properties,
    }


def _native_component(parent, path, lib_name, sha256, review=None):
    review_map = review.get("libraries", review) if isinstance(review, dict) else None
    entry = review_map.get(path) if isinstance(review_map, dict) else None
    if review_map is not None:
        if entry is None:
            raise ValueError("unreviewed bundled native library: " + path)
        if entry.get("sha256") != sha256:
            raise ValueError("bundled native library sha256 mismatch: " + path)
    comp = {
        "type": "library",
        "bom-ref": parent + "#" + path,
        "name": lib_name,
        "hashes": [{"alg": "SHA-256", "content": sha256}],
        "properties": [
            {"name": "relaybrain:bundled-in", "value": parent},
            {"name": "relaybrain:bundled-file", "value": path},
            {
                "name": "relaybrain:licence-review",
                "value": (
                    entry["review"]
                    if entry is not None
                    else "native library bundled in a wheel; not asserted by the licence audit (design N8)"
                ),
            },
        ],
    }
    if entry is not None:
        comp["licenses"] = _license_choice(entry["license"])
        comp["properties"].append({"name": "relaybrain:upstream-project", "value": entry["upstream"]})
    return comp


def bundled_components(distributions, review=None):
    """Native libraries bundled inside audited wheels, read from each distribution's installed files."""
    out = []
    seen_paths = set()
    review_map = review.get("libraries", review) if isinstance(review, dict) else None
    for dist in distributions:
        name = dist.metadata["Name"].lower().replace("_", "-")
        parent = "pkg:pypi/" + name + "@" + dist.version
        prefix = BUNDLING.get(name)
        if prefix is not None:
            for path in sorted(str(f) for f in (dist.files or ()) if str(f).startswith(prefix) and ".so" in str(f)):
                data = dist.locate_file(path).read_bytes()
                sha256 = hashlib.sha256(data).hexdigest()
                filename = path[len(prefix):]
                lib_name = filename.split("-", 1)[0].split(".", 1)[0]
                out.append(_native_component(parent, path, lib_name, sha256, review=review))
                seen_paths.add(path)
        if isinstance(review_map, dict):
            for path in sorted(str(f) for f in (dist.files or ())):
                if path in review_map and path not in seen_paths:
                    data = dist.locate_file(path).read_bytes()
                    sha256 = hashlib.sha256(data).hexdigest()
                    lib_name = review_map[path].get("name") or Path(path).name.split(".", 1)[0]
                    out.append(_native_component(parent, path, lib_name, sha256, review=review))
                    seen_paths.add(path)
    return out




def dpkg_components(status_text):
    """Debian packages installed in an image (the digester image's SBOM covers its OS packages too, design 7.2),
    read from dpkg's status file: every package whose status is `install ok installed`, by name, version and
    architecture. No licence is asserted for them (Debian copyright files; review belongs to N8)."""
    out = []
    for block in status_text.split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if line[:1] in (" ", "\t") or ":" not in line:
                continue
            key, _, value = line.partition(":")
            fields[key] = value.strip()
        if fields.get("Status") != "install ok installed" or "Package" not in fields:
            continue
        name, version, arch = fields["Package"], fields.get("Version", ""), fields.get("Architecture", "")
        purl = "pkg:deb/debian/" + name + "@" + version + ("?arch=" + arch if arch else "")
        out.append({"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl,
                    "properties": [{"name": "relaybrain:dependency-purpose", "value": "os-package"},
                                   {"name": "relaybrain:licence-review",
                                    "value": "Debian package; licence not asserted by the licence audit (design N8)"}]})
    return sorted(out, key=lambda c: c["name"])


def build(distributions, policy, dpkg_status=None, *, review=None, os_components=None):
    distributions = list(distributions)
    inventory = audit(distributions, policy)
    root = next(component(item) for item in inventory if item["name"] == "relaybrain")
    others = [component(item) for item in inventory if item["name"] != "relaybrain"]
    extra = list(os_components or ()) + (dpkg_components(dpkg_status) if dpkg_status else [])
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": root},
        "components": others + bundled_components(distributions, review=review) + extra,
    }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Build CycloneDX 1.6 SBOM from dependency policy")
    parser.add_argument("--policy", default="dependency-policy.json", help="Path to dependency policy JSON")
    parser.add_argument("--review", default=None, help="Optional path to native-libraries-review.json")
    parser.add_argument("--output", default="dist/sbom.cdx.json", help="Output SBOM file path")
    parser.add_argument("--dpkg-status", default=None, help="dpkg status file: add the image's Debian packages")
    args = parser.parse_args()
    policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
    review = json.loads(Path(args.review).read_text(encoding="utf-8")) if args.review else None
    status = Path(args.dpkg_status).read_text(encoding="utf-8") if args.dpkg_status else None
    bom = build(importlib.metadata.distributions(), policy, status, review=review)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    bundled = sum(1 for c in bom["components"] if "hashes" in c)
    print(
        "CycloneDX inventory written: "
        + str(len(bom["components"]) + 1)
        + " components ("
        + str(bundled)
        + " bundled native libraries)"
    )
