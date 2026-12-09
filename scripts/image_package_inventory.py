#!/usr/bin/env python3
"""Full installed-package inventory of one container image, as CycloneDX 1.6 (N8, F3).

The air-gapped install ships whole images (`docker save`), so the base layer is redistributed too. The per-image
SBOMs (`sbom.*.json`) stay the curated closure the product adds and are refused if copyleft; this inventory lists
EVERYTHING the image's package database holds (Debian `dpkg` status or Alpine `apk` installed database), base layer
included, and is not subject to the copyleft refusal: those packages are unmodified distribution packages whose
licence texts and sources are covered in docs/source-offer.md section 6.

    python scripts/image_package_inventory.py --image <ref> --key <manifest key> --output deployment/sbom/packages.<key>.json

Uses only the docker CLI (`create`, `cp`, `rm`) and the standard library; nothing is added to the lock.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

DPKG_STATUS = "/var/lib/dpkg/status"
APK_INSTALLED = "/lib/apk/db/installed"
OS_RELEASE = "/etc/os-release"


def parse_dpkg_status(text: str) -> list[dict]:
    out = []
    for block in text.split("\n\n"):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            if line[:1] in (" ", "\t") or ":" not in line:
                continue
            key, _, value = line.partition(":")
            fields[key] = value.strip()
        if fields.get("Status") != "install ok installed" or "Package" not in fields:
            continue
        source = fields.get("Source", fields["Package"]).split(" ")[0]
        out.append({"name": fields["Package"], "version": fields.get("Version", ""),
                    "arch": fields.get("Architecture", ""), "source": source, "licence": None})
    return sorted(out, key=lambda p: (p["name"], p["arch"]))


def parse_apk_installed(text: str) -> list[dict]:
    out = []
    for block in text.split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if len(line) > 2 and line[1] == ":":
                fields[line[0]] = line[2:].strip()
        if "P" not in fields:
            continue
        out.append({"name": fields["P"], "version": fields.get("V", ""), "arch": fields.get("A", ""),
                    "source": fields.get("o", fields["P"]), "licence": fields.get("L") or None})
    return sorted(out, key=lambda p: p["name"])


def parse_os_release(text: str) -> dict:
    values = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            key, _, value = line.partition("=")
            values[key] = value.strip().strip('"')
    return values


def build_inventory(key: str, image_ref: str, packages: list[dict], os_release: dict, ecosystem: str) -> dict:
    pin_digest = image_ref.partition("@sha256:")[2]
    os_id = os_release.get("ID", "unknown")
    os_version = os_release.get("VERSION_ID", "")
    components = []
    for p in packages:
        if ecosystem == "deb":
            purl = f"pkg:deb/{os_id}/{p['name']}@{p['version']}?arch={p['arch']}"
            review = ("Debian package; licence text is /usr/share/doc/" + p["name"] + "/copyright inside the image; "
                      "source package " + p["source"])
        else:
            purl = f"pkg:apk/{os_id}/{p['name']}@{p['version']}?arch={p['arch']}"
            review = "Alpine package; licence as declared by the package database; source package (origin) " + p["source"]
        comp = {"type": "library", "bom-ref": purl, "name": p["name"], "version": p["version"], "purl": purl,
                "properties": [{"name": "relaybrain:source-package", "value": p["source"]},
                               {"name": "relaybrain:licence-review", "value": review}]}
        if p["licence"]:
            comp["licenses"] = [{"expression": p["licence"]}]
        components.append(comp)
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "container",
                "bom-ref": "pkg:oci/" + key,
                "name": key,
                "properties": [{"name": "relaybrain:image-name", "value": key},
                               {"name": "relaybrain:inventory-scope", "value": "full-package-database"},
                               {"name": "relaybrain:inventory-image", "value": image_ref},
                               {"name": "relaybrain:inventory-base-digest", "value": pin_digest},
                               {"name": "relaybrain:os", "value": os_id + " " + os_version},
                               {"name": "relaybrain:package-ecosystem", "value": ecosystem}],
            }
        },
        "components": components,
    }


def _docker(*args: str) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout.strip()


def _copy_out(container: str, path: str, dest: Path) -> str | None:
    result = subprocess.run(["docker", "cp", "-L", f"{container}:{path}", str(dest)], capture_output=True)
    return dest.read_text(encoding="utf-8", errors="replace") if result.returncode == 0 else None


def inventory_image(image_ref: str, key: str, inventory_ref: str | None = None) -> dict:
    """`image_ref` is what docker runs; `inventory_ref` is what the file records (the pinned base or release ref)."""
    container = _docker("create", "--entrypoint", "true", image_ref)
    try:
        with tempfile.TemporaryDirectory(prefix="rb-inventory-") as td:
            tmp = Path(td)
            release = _copy_out(container, OS_RELEASE, tmp / "os-release") or ""
            dpkg = _copy_out(container, DPKG_STATUS, tmp / "dpkg-status")
            apk = _copy_out(container, APK_INSTALLED, tmp / "apk-installed")
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
    if dpkg is not None:
        packages, ecosystem = parse_dpkg_status(dpkg), "deb"
    elif apk is not None:
        packages, ecosystem = parse_apk_installed(apk), "apk"
    else:
        raise SystemExit("no dpkg or apk package database in " + image_ref)
    return build_inventory(key, inventory_ref or image_ref, packages, parse_os_release(release), ecosystem)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--image", required=True, help="image reference docker can create a container from")
    parser.add_argument("--key", required=True, help="images-manifest.json key")
    parser.add_argument("--record-ref", default=None, help="reference to record (default: --image)")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    bom = inventory_image(args.image, args.key, args.record_ref)
    Path(args.output).write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    print(args.key + ": " + str(len(bom["components"])) + " packages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
