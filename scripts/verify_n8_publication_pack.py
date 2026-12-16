#!/usr/bin/env python3
"""Verify the RelayBrain N8 Licence, Images, SBOM, Source Offer, Threat Notes & Residue/Terminology pack.

Enforces:
1. Wheel + bundled native libraries (psycopg-binary/libpq, pypdfium2, pillow, lxml, cryptography)
   licence review and SHA-256 verification.
2. Per-image CycloneDX 1.6 SBOMs (relaybrain, relaybrain-clockd, relaybrain-digest, pgvector) and
   refusal of any GPL/AGPL/SSPL component across all wheel and image closures.
3. Digest-pinned pgvector/pgvector image reference (>= 0.8.0-pg16@sha256:...) across installer.py and SBOMs.
4. Complete LGPL-3.0-only (psycopg, psycopg-pool, psycopg-binary) and MPL-2.0 (certifi, tqdm) source offer
   in NOTICE, deployment/sbom/source-offer.json, and docs/source-offer.md.
5. Threat notes (docs/threat-notes.md and README.md) and repository-wide residue/terminology gate across git ls-files.
   The residue gate checks CLASSES (private IPv4 literal, real domain name, home/estate/user-drive path, private
   environment file name, DEV key id) and names no deployment value; the deployment-specific set is loaded from
   outside the tree (scripts/residue_patterns.py), and a pass without it says so on stderr and in the report.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.metadata
import importlib.util
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_residue_patterns():
    path = Path(__file__).resolve().parent / "residue_patterns.py"
    spec = importlib.util.spec_from_file_location("relaybrain_residue_patterns", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Generic residue classes (domain, home/estate path) and the loader of the deployment-specific set, which lives
# OUTSIDE the tree (scripts/residue_patterns.py says where from).
residue_patterns = _load_residue_patterns()

# The ONLY allowed residue exceptions (owner ruling E878). Each entry is bound three ways: the exact repo-relative path,
# the class label the deployment set reports for the finding, and the sha256 of the exact line text (no line terminator).
# It stops applying the moment the line changes, never covers another file or class, and an entry that matches nothing
# while the deployment set is loaded FAILS the gate (stale). The matched text is not written down here: the hash stands in.
ALLOWED_RESIDUE_EXCEPTIONS: tuple[dict[str, str], ...] = (
    {
        "path": "LICENSE",
        "label": "personal operator attribution",
        "line_sha256": "671de1811c1835f04a4ff74e332baad94571ffc47d8592d45a78530c068a575f",
    },
)

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PGVECTOR_PIN_RE = re.compile(r"^pgvector/pgvector:(\d+)\.(\d+)\.(\d+)-pg16@sha256:([0-9a-f]{64})$")
LLAMACPP_PIN_RE = re.compile(r"^ghcr\.io/ggml-org/llama\.cpp:server@sha256:([0-9a-f]{64})$")
# The lookahead lets an address end a sentence ("... at 10.0.0.1.") while a fifth octet still breaks the match.
IP_PATTERN = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9]|\.[0-9])")
RFC1918_NETWORKS = tuple(
    ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)

# Value-scoped RFC1918 fixture/default allowances per file (any unlisted private IP fails closed).
RFC1918_FIXTURE_VALUES: dict[str, set[str]] = {
    "CHANGELOG.md": {"172.31.251.0"},
    "scripts/reboot_drill.py": {"172.31.251.0", "172.31.251.10"},
    "docs/installer.md": {"172.28.0.10"},
    "src/relaybrain/installer.py": {"172.28.0.0"},
    "tests/support/digest_drill_hostile.py": {"10.0.2.2", "172.17.0.1"},
    "tests/support/clockd_fixture.py": {"172.31.250.10"},
    "tests/test_association_link.py": {"10.0.0.2"},
    "tests/test_clock_collector.py": {"10.0.0.2", "10.0.0.3"},
    "tests/test_clockd_client.py": {"172.31.250.11"},
    "tests/test_clockd_profile.py": {"10.0.0.2"},
    "tests/test_clockd_rootful_live.py": {"172.31.250.0", "172.31.250.10", "172.31.251.0"},
    "tests/test_connectors_relayhall.py": {"10.0.0.1"},
    "tests/test_container_entrypoint.py": {"10.0.0.2", "10.9.9.9"},
    "tests/test_container_images_live.py": {"172.31.250.10"},
    "tests/test_dd2_governor_documents.py": {"10.0.0.9"},
    "tests/test_dev_pg_candidate.py": {"192.168.0.2"},
    "tests/test_documents.py": {"10.0.0.2"},
    "tests/test_governor_deploy.py": {"10.0.0.9"},
    "tests/test_installer.py": {"10.89.3.0", "172.28.0.0", "172.28.0.10", "172.29.0.0", "172.29.0.10",
                                "172.30.0.0", "172.30.0.1", "172.30.0.5"},
    "tests/test_installer_live.py": {"172.28.0.10"},
    "tests/test_pg_deployment_config.py": {"10.0.0.2", "10.0.0.3"},
    "tests/test_pg_live_guard.py": {"172.18.0.3"},
    "tests/test_pg_service.py": {"10.0.0.2"},
    "tests/test_reboot_drill.py": {"10.0.0.5", "172.31.250.0", "172.31.250.1", "172.31.251.1"},
    "tests/test_runtime_supervision.py": {"10.0.0.2"},
    "tests/test_n8_publication_pack.py": {"10.99.88.77"},
}

p_self = str(Path(__file__).relative_to(ROOT)).replace(chr(92), chr(47))
# The scanners and their tests name the retired brand to refuse it; only that terminology check skips them. Every
# residue class (address, domain, path, deployment set) scans them like any other file, and this file is exempt
# from the private-IPv4 class alone (its RFC 1918 range constants and the value allowances above).
SCANNER_SELF_PATHS = {
    "scripts/validate_dev_pg_candidate.py",
    "scripts/verify_n8_publication_pack.py",
    "scripts/n8_mutation_proof.py",
    "tests/test_n8_publication_pack.py",
}

LEGACY_STAMP_REJECTION_PATHS = {
    "src/relaybrain/governor.py",
    "tests/test_governor.py",
    "tests/test_governor_nonproject.py",
    "tests/test_kf_driver.py",
    # The Knowledge Fabric's stored vault format, not branding: the frontmatter key `clawboard-project-id` and the
    # vault path `knowledge/sources/clawboard/` (KV-2 search ratings, V1 vault notes door; batch-4 integration).
    "docs/knowledge-fabric-driver.md",
    "src/relaybrain/drivers/fabric.py",
    "src/relaybrain/drivers/vault_notes.py",
    "tests/test_search_ratings.py",
    "tests/test_vault_notes.py",
}

BINARY_SUFFIXES = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".webp",
        ".avif",
        ".bmp",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".pdf",
        ".zip",
        ".gz",
        ".tgz",
        ".bz2",
        ".xz",
        ".7z",
        ".tar",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".wasm",
        ".pyc",
        ".bin",
    }
)

# Archives that are not skipped by suffix: a .docx (a zip of XML whose OOXML namespace URLs the residue scan would
# flag) is exempt from the text scan ONLY at this exact path with exactly these bytes. Any other .docx, or this one
# changed, is scanned as text and fails (a NUL byte); a changed fixture is reported as such. Regenerating the fixture
# (tests/support/make_digest_fixtures.py) means updating its sha256 here, which a reviewer sees.
EXEMPT_ARCHIVES = {
    "tests/fixtures/digest/polish.docx": "88538487e9ad6623b71c087e85dcfb8617c059f8dd071f3e89ab92fdb65f5fd4",
}


def archive_exemption(rel: str, raw: bytes) -> str | None:
    """"exempt" when `rel` is an exempt archive with its recorded sha256; a violation message when it is listed but
    its bytes changed; None when it is not listed (the file is then scanned like any other)."""
    expected = EXEMPT_ARCHIVES.get(rel)
    if expected is None:
        return None
    actual = hashlib.sha256(raw).hexdigest()
    if actual == expected:
        return "exempt"
    return f"{rel}: exempt archive changed (sha256 {actual} is not the recorded {expected})"


def _extract_licenses(component: dict) -> list[str]:
    licenses = component.get("licenses")
    if not isinstance(licenses, list) or not licenses:
        return []
    out: list[str] = []
    for item in licenses:
        if not isinstance(item, dict):
            continue
        if "expression" in item and isinstance(item["expression"], str):
            out.append(item["expression"].strip())
        elif "license" in item and isinstance(item["license"], dict):
            lic_id = item["license"].get("id") or item["license"].get("name") or ""
            if isinstance(lic_id, str) and lic_id.strip():
                out.append(lic_id.strip())
    return out


# Ratified exception (ATTACHMENTS-DIGESTION-DESIGN-RATIFIED-2026-12-01 §15 row 7):
# Separate-process CLI tools executed via execve in the network-isolated digester container only,
# never dynamically or statically linked into Python or RelayBrain code.
DIGEST_SUBPROCESS_COPYLEFT_EXCEPTIONS: dict[tuple[str, str, str], str] = {
    (
        "sbom.digest.json",
        "ffmpeg",
        "pkg:deb/debian/ffmpeg@7:5.1.9-0+deb12u1?arch=amd64&distro=debian-12",
    ): "separate-process-cli:ratified-2026-12-01-section-15-row-7",
}


def _is_exempt_digest_subprocess(comp: dict, label: str) -> bool:
    key = (label, str(comp.get("name", "")), str(comp.get("purl", "")))
    expected_basis = DIGEST_SUBPROCESS_COPYLEFT_EXCEPTIONS.get(key)
    if expected_basis is None or comp.get("type") != "application":
        return False
    props = {
        p.get("name"): p.get("value")
        for p in comp.get("properties", [])
        if isinstance(p, dict)
    }
    return (
        props.get("relaybrain:dependency-purpose") == "os-runtime-subprocess"
        and props.get("relaybrain:copyleft-exception") == expected_basis
    )


def _is_forbidden_copyleft(lic_str: str) -> bool:
    tokens = re.split(r"[\s,()/]+", lic_str.strip())
    for tok in tokens:
        if not tok or tok in ("AND", "OR", "WITH"):
            continue
        upper = tok.upper()
        if upper.startswith("LGPL"):
            continue
        if upper.startswith(("GPL", "AGPL", "SSPL")) or "-GPL" in upper or "AGPL" in upper or "SSPL" in upper:
            return True
    return False


def check_sbom_no_copyleft(sbom: dict, label: str = "sbom") -> None:
    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.6" or sbom.get("$schema") != "http://cyclonedx.org/schema/bom-1.6.schema.json" or "" in sbom:
        raise ValueError(f"invalid CycloneDX 1.6 header in {label}")
    root_comp = sbom.get("metadata", {}).get("component")
    components = [root_comp] if isinstance(root_comp, dict) else []
    components.extend(sbom.get("components", []))
    if not components:
        raise ValueError(f"empty component list in {label}")
    for comp in components:
        name = comp.get("name", "<unnamed>")
        lics = _extract_licenses(comp)
        if not lics:
            raise ValueError(f"missing licence on component {name} in {label}")
        for lic in lics:
            if not lic or lic.upper() == "UNREVIEWED" or lic.upper() == "UNKNOWN":
                raise ValueError(f"unreviewed licence on component {name} in {label}: {lic}")
            if _is_forbidden_copyleft(lic) and not _is_exempt_digest_subprocess(comp, label):
                raise ValueError(f"refused copyleft licence in {label} on {name}: {lic}")


def check_native_library_review(review_data: dict, sboms: list[dict]) -> None:
    libraries = review_data.get("libraries")
    if not isinstance(libraries, dict) or not libraries:
        raise ValueError("native-libraries-review.json must contain a non-empty 'libraries' mapping")
    for path, entry in libraries.items():
        if not isinstance(entry, dict):
            raise ValueError(f"invalid review entry for {path}")
        sha = entry.get("sha256", "")
        lic = entry.get("license", "").strip()
        upstream = entry.get("upstream", "").strip()
        review_note = entry.get("review", "").strip()
        if not SHA256_RE.match(sha):
            raise ValueError(f"invalid sha256 on native library {path}")
        if not lic or lic.upper() in ("UNREVIEWED", "UNKNOWN", "NONE"):
            raise ValueError(f"unreviewed or invalid licence on native library {path}: {lic}")
        if _is_forbidden_copyleft(lic):
            raise ValueError(f"refused copyleft licence on native library {path}: {lic}")
        if not upstream or not review_note:
            raise ValueError(f"missing upstream or review note on native library {path}")

    for sbom in sboms:
        for comp in sbom.get("components", []):
            props = {p["name"]: p["value"] for p in comp.get("properties", []) if isinstance(p, dict)}
            bundled_file = props.get("relaybrain:bundled-file")
            if not bundled_file:
                continue
            lib_name = comp.get("name", bundled_file)
            if bundled_file not in libraries:
                raise ValueError(f"unreviewed bundled native library {lib_name} ({bundled_file})")
            expected_entry = libraries[bundled_file]
            hashes = comp.get("hashes", [])
            sha_list = [h.get("content") for h in hashes if isinstance(h, dict) and h.get("alg") == "SHA-256"]
            if not sha_list or sha_list[0] != expected_entry["sha256"]:
                raise ValueError(f"sha256 mismatch on bundled native library {lib_name} ({bundled_file})")
            lic_str = expected_entry["license"]
            if not lic_str or lic_str.upper() == "UNREVIEWED":
                raise ValueError(f"unreviewed bundled native library {lib_name} ({bundled_file})")


def verify_wheel_and_native_libraries(root: Path = ROOT) -> dict:
    core_policy = json.loads((root / "dependency-policy.json").read_text(encoding="utf-8"))
    review_data = json.loads((root / "deployment" / "sbom" / "native-libraries-review.json").read_text(encoding="utf-8"))
    wheel_sbom = json.loads((root / "deployment" / "sbom" / "sbom.wheel.json").read_text(encoding="utf-8"))
    digest_sbom = json.loads((root / "deployment" / "digester" / "sbom.digest.json").read_text(encoding="utf-8"))

    check_sbom_no_copyleft(wheel_sbom, label="sbom.wheel.json")
    check_sbom_no_copyleft(digest_sbom, label="sbom.digest.json")
    check_native_library_review(review_data, [wheel_sbom, digest_sbom])

    pypi_comps = {
        c["name"]: c["version"]
        for c in [wheel_sbom["metadata"]["component"], *wheel_sbom["components"]]
        if c.get("purl", "").startswith("pkg:pypi/")
    }
    expected_dists = {k.lower().replace("_", "-"): v for k, v in core_policy["distributions"].items()}
    if pypi_comps != expected_dists:
        raise ValueError("sbom.wheel.json PyPI distributions do not match dependency-policy.json")

    return {
        "ok": True,
        "wheel_distributions": len(pypi_comps),
        "reviewed_native_libraries": len(review_data["libraries"]),
    }


def validate_pgvector_pin_value(pin_value: str, expected_pin: str | None = None) -> dict:
    match = PGVECTOR_PIN_RE.match(pin_value.strip())
    if not match:
        raise ValueError(f"pgvector image pin is not digest-pinned: {pin_value!r}")
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    if (major, minor, patch) < (0, 8, 0):
        raise ValueError(f"pgvector version {(major, minor, patch)} is below minimum 0.8.0")
    digest = match.group(4)
    if expected_pin is not None and pin_value.strip() != expected_pin.strip():
        raise ValueError(f"pgvector pin digest mismatch: got {pin_value!r}, expected {expected_pin!r}")
    return {"version": f"{major}.{minor}.{patch}", "digest": digest, "pin": pin_value.strip()}


def verify_pgvector_image_pin(root: Path = ROOT) -> dict:
    installer_src = (root / "src" / "relaybrain" / "installer.py").read_text(encoding="utf-8")
    pin_match = re.search(
        r'(?:PGVECTOR_IMAGE_PIN|PG_IMAGE)\s*=\s*\(\s*"([^"]+)"\s*"([^"]+)"\s*\)|(?:PGVECTOR_IMAGE_PIN|PG_IMAGE)\s*=\s*"([^"]+)"',
        installer_src,
    )
    if not pin_match:
        raise ValueError("PG_IMAGE / PGVECTOR_IMAGE_PIN not found in src/relaybrain/installer.py")
    installer_pin = (
        (pin_match.group(1) + pin_match.group(2)) if pin_match.group(1) is not None else pin_match.group(3)
    )
    validated = validate_pgvector_pin_value(installer_pin)

    pgvector_sbom = json.loads((root / "deployment" / "sbom" / "sbom.pgvector.json").read_text(encoding="utf-8"))
    check_sbom_no_copyleft(pgvector_sbom, label="sbom.pgvector.json")
    props = {
        p["name"]: p["value"]
        for p in pgvector_sbom.get("metadata", {}).get("component", {}).get("properties", [])
        if isinstance(p, dict)
    }
    sbom_pin = props.get("relaybrain:image-pin", "")
    validate_pgvector_pin_value(sbom_pin, expected_pin=installer_pin)

    images_manifest = json.loads((root / "deployment" / "sbom" / "images-manifest.json").read_text(encoding="utf-8"))
    manifest_pin = images_manifest.get("images", {}).get("pgvector", {}).get("image_pin", "")
    validate_pgvector_pin_value(manifest_pin, expected_pin=installer_pin)

    return {"ok": True, "pin": installer_pin, "version": validated["version"], "digest": validated["digest"]}


def validate_llamacpp_pin_value(pin_value: str, expected_pin: str | None = None) -> dict:
    match = LLAMACPP_PIN_RE.match(pin_value.strip())
    if not match:
        raise ValueError(f"llamacpp image pin is not digest-pinned: {pin_value!r}")
    digest = match.group(1)
    if expected_pin is not None and pin_value.strip() != expected_pin.strip():
        raise ValueError(f"llamacpp pin digest mismatch: got {pin_value!r}, expected {expected_pin!r}")
    return {"digest": digest, "pin": pin_value.strip()}


def verify_llamacpp_image_pin(root: Path = ROOT) -> dict:
    em_src = (root / "src" / "relaybrain" / "foundation" / "embedding_models.py").read_text(encoding="utf-8")
    pin_match = re.search(r'LLAMACPP_IMAGE\s*=\s*"([^"]+)"', em_src)
    if not pin_match:
        raise ValueError("LLAMACPP_IMAGE not found in src/relaybrain/foundation/embedding_models.py")
    expected_pin = pin_match.group(1)
    validated = validate_llamacpp_pin_value(expected_pin)

    llamacpp_sbom = json.loads((root / "deployment" / "sbom" / "sbom.llamacpp.json").read_text(encoding="utf-8"))
    check_sbom_no_copyleft(llamacpp_sbom, label="sbom.llamacpp.json")
    props = {
        p["name"]: p["value"]
        for p in llamacpp_sbom.get("metadata", {}).get("component", {}).get("properties", [])
        if isinstance(p, dict)
    }
    validate_llamacpp_pin_value(props.get("relaybrain:image-pin", ""), expected_pin=expected_pin)

    images_manifest = json.loads((root / "deployment" / "sbom" / "images-manifest.json").read_text(encoding="utf-8"))
    manifest_pin = images_manifest.get("images", {}).get("llamacpp", {}).get("image_pin", "")
    validate_llamacpp_pin_value(manifest_pin, expected_pin=expected_pin)
    return {"ok": True, "pin": expected_pin, "digest": validated["digest"]}


def verify_image_sboms(root: Path = ROOT) -> dict:
    root_digest_policy = (root / "dependency-policy.digest.json").read_bytes()
    deploy_digest_policy = (root / "deployment" / "digester" / "dependency-policy.digest.json").read_bytes()
    if root_digest_policy != deploy_digest_policy:
        raise ValueError("deployment/digester/dependency-policy.digest.json differs from dependency-policy.digest.json")

    digester_sbom_bytes = (root / "deployment" / "digester" / "sbom.digest.json").read_bytes()
    mirror_sbom_bytes = (root / "deployment" / "sbom" / "sbom.digest.json").read_bytes()
    if digester_sbom_bytes != mirror_sbom_bytes:
        raise ValueError("deployment/digester/sbom.digest.json differs from deployment/sbom/sbom.digest.json")

    sbom_files = {
        "relaybrain": root / "deployment" / "sbom" / "sbom.relaybrain.json",
        "relaybrain-clockd": root / "deployment" / "sbom" / "sbom.clockd.json",
        "relaybrain-digest": root / "deployment" / "digester" / "sbom.digest.json",
        "pgvector": root / "deployment" / "sbom" / "sbom.pgvector.json",
        "llamacpp": root / "deployment" / "sbom" / "sbom.llamacpp.json",
        "gateway": root / "deployment" / "sbom" / "sbom.gateway.json",
    }
    summary: dict[str, int] = {}
    for key, path in sbom_files.items():
        if not path.is_file():
            raise ValueError(f"missing SBOM file for {key}: {path}")
        data = json.loads(path.read_text(encoding="utf-8"))
        check_sbom_no_copyleft(data, label=path.name)
        summary[key] = len(data.get("components", [])) + 1

    # Verify clock_probe.c hash in sbom.clockd.json
    clockd_sbom = json.loads(sbom_files["relaybrain-clockd"].read_text(encoding="utf-8"))
    probe_sha = hashlib.sha256((root / "scripts" / "clock_probe.c").read_bytes()).hexdigest()
    probe_comps = [c for c in clockd_sbom["components"] if c.get("name") == "clock_probe"]
    if not probe_comps or probe_comps[0].get("hashes", [{}])[0].get("content") != probe_sha:
        raise ValueError("clock_probe sha256 mismatch in sbom.clockd.json")

    # Verify digester SBOM covers all distributions in dependency-policy.digest.json + tesseract-ocr + libpdfium
    digest_policy = json.loads(root_digest_policy.decode("utf-8"))
    digest_sbom = json.loads(digester_sbom_bytes.decode("utf-8"))
    digest_pypi = {
        c["name"]: c["version"]
        for c in [digest_sbom["metadata"]["component"], *digest_sbom["components"]]
        if c.get("purl", "").startswith("pkg:pypi/")
    }
    expected_digest_dists = {k.lower().replace("_", "-"): v for k, v in digest_policy["distributions"].items()}
    if digest_pypi != expected_digest_dists:
        raise ValueError("sbom.digest.json PyPI distributions do not match dependency-policy.digest.json")
    all_digest_names = {c.get("name") for c in digest_sbom["components"]}
    for required_name in ("tesseract-ocr", "tesseract-ocr-eng", "tesseract-ocr-pol", "ffmpeg", "libpdfium"):
        if required_name not in all_digest_names:
            raise ValueError(f"sbom.digest.json missing required component: {required_name}")

    # Verify every Dockerfile-backed entry in images-manifest.json agrees with Dockerfile FROM and SBOM base-image property
    images_manifest = json.loads((root / "deployment" / "sbom" / "images-manifest.json").read_text(encoding="utf-8"))
    for key, spec in images_manifest.get("images", {}).items():
        df_rel = spec.get("dockerfile")
        manifest_base = spec.get("base_image")
        if not df_rel or not manifest_base:
            continue
        df_text = (root / df_rel).read_text(encoding="utf-8")
        from_lines = [
            line.strip().split()[1]
            for line in df_text.splitlines()
            if line.strip().upper().startswith("FROM ") and "@sha256:" in line
        ]
        if manifest_base not in from_lines:
            raise ValueError(
                f"images-manifest.json base_image mismatch for {key}: manifest={manifest_base!r}, {df_rel} FROM={from_lines!r}"
            )
        sbom_path = root / spec["sbom"]
        sbom_data = json.loads(sbom_path.read_text(encoding="utf-8"))
        sbom_props = {
            p.get("name"): p.get("value")
            for p in sbom_data.get("metadata", {}).get("properties", [])
        }
        if sbom_props.get("relaybrain:base-image") != manifest_base:
            raise ValueError(
                f"{spec['sbom']} relaybrain:base-image mismatch for {key}: "
                f"sbom={sbom_props.get('relaybrain:base-image')!r}, manifest={manifest_base!r}"
            )

    verify_pgvector_image_pin(root)
    verify_llamacpp_image_pin(root)
    return {"ok": True, "images": summary}


def _module_string_constants(source: str) -> dict[str, str]:
    consts: dict[str, str] = {}
    for node in ast.parse(source).body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
            consts[node.targets[0].id] = node.value.value
    return consts


def installer_image_references(root: Path = ROOT) -> dict:
    """Every image the installer pulls or builds, read from src/relaybrain/installer.py by AST: the `*_IMAGE`
    string constants (an attribute alias such as embedding_models.X is resolved in its own module) and every
    (service, Dockerfile, stage) of IMAGE_BUILDS."""
    installer_src = (root / "src" / "relaybrain" / "installer.py").read_text(encoding="utf-8")
    tree = ast.parse(installer_src)
    consts = _module_string_constants(installer_src)
    pins: dict[str, str] = {}
    builds: list[tuple[str, str, str | None]] = []
    for node in tree.body:
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)):
            continue
        name = node.targets[0].id
        if name.endswith("_IMAGE"):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                pins[name] = node.value.value
            elif isinstance(node.value, ast.Attribute) and isinstance(node.value.value, ast.Name):
                module_path = root / "src" / "relaybrain" / "foundation" / (node.value.value.id + ".py")
                if not module_path.is_file():
                    raise ValueError(f"installer image constant {name} aliases an unreadable module")
                resolved = _module_string_constants(module_path.read_text(encoding="utf-8")).get(node.value.attr)
                if resolved is None:
                    raise ValueError(f"installer image constant {name} does not resolve to a string")
                pins[name] = resolved
            else:
                raise ValueError(f"installer image constant {name} is not a string literal or module alias")
        elif name == "IMAGE_BUILDS" and isinstance(node.value, ast.Tuple):
            for entry in node.value.elts:
                if not (isinstance(entry, ast.Tuple) and len(entry.elts) == 3):
                    raise ValueError("IMAGE_BUILDS entry is not a (service, Dockerfile, stage) tuple")
                values = []
                for part in entry.elts:
                    if isinstance(part, ast.Constant):
                        values.append(part.value)
                    elif isinstance(part, ast.Name) and part.id in consts:
                        values.append(consts[part.id])
                    else:
                        raise ValueError("IMAGE_BUILDS entry holds a value the verifier cannot resolve")
                builds.append((values[0], values[1], values[2]))
    if not pins or not builds:
        raise ValueError("no installer image constants or IMAGE_BUILDS found in src/relaybrain/installer.py")
    return {"pins": pins, "builds": builds}


def check_installer_images_in_manifest(references: dict, images_manifest: dict) -> None:
    """Every image the installer uses must have an images-manifest.json entry (F4: a shipped image outside the pack)."""
    images = images_manifest.get("images", {})
    manifest_pins = {spec.get("image_pin"): key for key, spec in images.items() if spec.get("image_pin")}
    for const, pin in sorted(references["pins"].items()):
        if pin not in manifest_pins:
            raise ValueError(f"installer image constant {const} ({pin}) has no images-manifest.json entry")
    for service, dockerfile, stage in references["builds"]:
        owners = [spec for spec in images.values() if spec.get("dockerfile") == dockerfile]
        if not owners:
            raise ValueError(f"installer builds {service} from {dockerfile}, which has no images-manifest.json entry")
        if stage is not None and not any(stage in spec.get("targets", []) for spec in owners):
            raise ValueError(f"installer builds {service} (stage {stage}) with no images-manifest.json target for it")


def check_package_inventory(inventory: dict, spec: dict, key: str, label: str) -> int:
    """A full package inventory (scripts/image_package_inventory.py): a valid CycloneDX 1.6 header, the manifest's
    pinned image reference, and at least one package. Copyleft is NOT refused here: it is the base layer as shipped."""
    if (inventory.get("bomFormat") != "CycloneDX" or inventory.get("specVersion") != "1.6"
            or inventory.get("$schema") != "http://cyclonedx.org/schema/bom-1.6.schema.json"):
        raise ValueError(f"invalid CycloneDX 1.6 header in {label}")
    props = {p.get("name"): p.get("value") for p in inventory.get("metadata", {}).get("component", {}).get("properties", [])
             if isinstance(p, dict)}
    if props.get("relaybrain:inventory-scope") != "full-package-database":
        raise ValueError(f"{label} is not a full package-database inventory for {key}")
    expected = spec.get("base_image") or spec.get("image_pin")
    if props.get("relaybrain:inventory-image") != expected:
        raise ValueError(f"{label} inventory image mismatch for {key}: inventory={props.get('relaybrain:inventory-image')!r}, "
                         f"manifest={expected!r}")
    components = inventory.get("components", [])
    if not components or not all(isinstance(c, dict) and c.get("name") and c.get("version") for c in components):
        raise ValueError(f"{label} has no packages or a package without name and version")
    return len(components)


DIGEST_REF_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9./_-]*:[A-Za-z0-9._-]+)@sha256:([0-9a-f]{64})")


def check_pin_digests_agree(references: dict, images_manifest: dict, texts: dict[str, str]) -> None:
    """Every `repo:tag@sha256:<digest>` of an installer image that NOTICE, the source offer or the manifest cites must carry
    the installer's digest, and NOTICE must cite the pgvector and gateway pins at all. A different digest (for instance a
    local image id taken for a repository digest) fails."""
    by_ref = {pin.split("@")[0]: pin.split("@")[1] for pin in references["pins"].values() if "@sha256:" in pin}
    for label, text in texts.items():
        for ref, digest in DIGEST_REF_RE.findall(text):
            expected = by_ref.get(ref)
            if expected is not None and "sha256:" + digest != expected:
                raise ValueError(f"{label} cites {ref} at sha256:{digest[:8]}, but the installer pins {expected[:15]}")
    for key, spec in images_manifest.get("images", {}).items():
        pin = spec.get("image_pin")
        if pin and "@sha256:" in pin and spec.get("repo_digest") != pin.split("@")[1]:
            raise ValueError(f"images-manifest.json repo_digest of {key} differs from its image_pin digest")
    notice = texts.get("NOTICE", "")
    for const in ("PG_IMAGE", "GATEWAY_IMAGE"):
        if const in references["pins"] and references["pins"][const] not in notice:
            raise ValueError(f"NOTICE does not cite the installer pin of {const}")


def verify_installer_images_and_inventories(root: Path = ROOT) -> dict:
    images_manifest = json.loads((root / "deployment" / "sbom" / "images-manifest.json").read_text(encoding="utf-8"))
    references = installer_image_references(root)
    check_installer_images_in_manifest(references, images_manifest)
    check_pin_digests_agree(references, images_manifest, {
        "NOTICE": (root / "NOTICE").read_text(encoding="utf-8"),
        "docs/source-offer.md": (root / "docs" / "source-offer.md").read_text(encoding="utf-8"),
        "deployment/sbom/source-offer.json": (root / "deployment" / "sbom" / "source-offer.json").read_text(encoding="utf-8"),
    })
    counts: dict[str, int] = {}
    for key, spec in images_manifest.get("images", {}).items():
        if "unit" in spec:
            continue  # a host service (clockd), not a container image
        rel = spec.get("package_inventory")
        if not rel:
            raise ValueError(f"images-manifest.json entry {key} has no package_inventory (full package list of the shipped image)")
        inventory = json.loads((root / rel).read_text(encoding="utf-8"))
        counts[key] = check_package_inventory(inventory, spec, key, rel)
        if spec.get("sbom") and not (root / spec["sbom"]).is_file():
            raise ValueError(f"missing SBOM file for {key}: {spec['sbom']}")
    digest_inventory = json.loads((root / images_manifest["images"]["relaybrain-digest"]["package_inventory"])
                                  .read_text(encoding="utf-8"))
    if "ffmpeg" not in {c["name"] for c in digest_inventory["components"]}:
        raise ValueError("relaybrain-digest package inventory does not list ffmpeg")
    offer_data = json.loads((root / "deployment" / "sbom" / "source-offer.json").read_text(encoding="utf-8"))
    offer_inventories = (offer_data.get("base_layers") or {}).get("inventories")
    expected_inventories = {
        k: v["package_inventory"]
        for k, v in images_manifest.get("images", {}).items()
        if "unit" not in v
    }
    if offer_inventories != expected_inventories:
        raise ValueError(
            "source-offer.json base_layers.inventories does not match images-manifest.json: "
            f"source_offer={sorted((offer_inventories or {}).items())!r} vs manifest={sorted(expected_inventories.items())!r}"
        )
    return {"ok": True, "inventory_packages": counts, "installer_images": sorted(images_manifest["images"])}


FFMPEG_TOKENS = ("ffmpeg", "7:5.1.9-0+deb12u1", "GPL-2.0-or-later")
GATEWAY_TOKENS = ("nginx:1.27-alpine@sha256:4ff102c5d78d254a6f0da062b3cf39eaf07f01eec0927fd21e219d0af8bc0591",)


def check_ffmpeg_and_gateway_offer(text: str, label: str) -> None:
    for token in FFMPEG_TOKENS + GATEWAY_TOKENS:
        if token not in text:
            raise ValueError(f"{label} is missing source offer token: {token}")



def check_source_offer_contents(notice_text: str, offer_data: dict) -> None:
    source_text = notice_text
    lgpl_block = offer_data.get("lgpl_3_0_only")
    if not isinstance(lgpl_block, dict):
        raise ValueError("missing lgpl_3_0_only block in source-offer.json")
    required_lgpl = {
        "psycopg": ("3.3.6", "psycopg-3.3.6.tar.gz", "c081f2250df751a943036e42db6df4571c66cd0aabe8291a7a506512b12007d2"),
        "psycopg-pool": (
            "3.3.3",
            "psycopg_pool-3.3.3.tar.gz",
            "df87b5d9d0ad7db37f6cdad4fa8ce113d250f5997f6db38e9a99192fb67f9e1d",
        ),
        "psycopg-binary": (
            "3.3.6",
            "psycopg_c-3.3.6.tar.gz",
            "29c568426ad61c1b702c7d73505c43ca2c9fc5d97a8431d8d9049e731e319ff8",
        ),
    }
    for pkg, (ver, tarball, sdist_sha) in required_lgpl.items():
        entry = lgpl_block.get(pkg)
        if not isinstance(entry, dict):
            raise ValueError(f"missing LGPL-3.0-only source offer entry for {pkg}")
        if entry.get("version") != ver or entry.get("sdist_filename") != tarball or entry.get("sdist_sha256") != sdist_sha:
            raise ValueError(f"mismatched LGPL-3.0-only source offer metadata for {pkg}")
        for needle in (f"{pkg} {ver}", tarball, sdist_sha):
            if needle not in notice_text:
                raise ValueError(f"NOTICE is missing LGPL-3.0-only source offer token: {needle}")

    gpl_block = offer_data.get("gpl_2_0_or_later_separate_process")
    if not isinstance(gpl_block, dict) or not isinstance(gpl_block.get("ffmpeg"), dict):
        raise ValueError("missing gpl_2_0_or_later_separate_process.ffmpeg block in source-offer.json")
    ffmpeg = gpl_block["ffmpeg"]
    if (ffmpeg.get("version") != "7:5.1.9-0+deb12u1" or ffmpeg.get("license") != "GPL-2.0-or-later"
            or ffmpeg.get("source_package") != "ffmpeg" or not ffmpeg.get("source_files")):
        raise ValueError("mismatched ffmpeg source offer metadata in source-offer.json")
    gateway = offer_data.get("gateway_image")
    if not isinstance(gateway, dict) or gateway.get("image_pin") not in GATEWAY_TOKENS:
        raise ValueError("missing or mismatched gateway_image block in source-offer.json")
    check_ffmpeg_and_gateway_offer(source_text, "NOTICE or docs/source-offer.md")

    mpl_block = offer_data.get("mpl_2_0")
    if not isinstance(mpl_block, dict):
        raise ValueError("missing mpl_2_0 block in source-offer.json")
    required_mpl = {
        "certifi": (
            "2026.10.18",
            "https://pypi.org/project/certifi/2026.10.18/",
            "73191c47aaa79da394e8fee2dbc2ec827432cab56311122c9e47abf79e390f62",
        ),
        "tqdm": (
            "4.70.1",
            "https://pypi.org/project/tqdm/4.70.1/",
            "c293e525e6fef9c20e8728fd4612df02a0aa31bb5fe91ecd93e123b1b7bffa73",
        ),
    }
    for pkg, (ver, url, wheel_sha) in required_mpl.items():
        entry = mpl_block.get(pkg)
        if not isinstance(entry, dict):
            raise ValueError(f"missing MPL-2.0 source pointer entry for {pkg}")
        if entry.get("version") != ver or entry.get("upstream_url") != url or entry.get("wheel_sha256") != wheel_sha:
            raise ValueError(f"mismatched MPL-2.0 source pointer metadata for {pkg}")
        for needle in (f"{pkg} {ver}", url, wheel_sha):
            if needle not in notice_text:
                raise ValueError(f"NOTICE is missing MPL-2.0 source pointer token for {pkg}: {needle}")


def verify_source_offer(root: Path = ROOT) -> dict:
    notice_text = (root / "NOTICE").read_text(encoding="utf-8")
    offer_data = json.loads((root / "deployment" / "sbom" / "source-offer.json").read_text(encoding="utf-8"))
    source_offer_md = (root / "docs" / "source-offer.md").read_text(encoding="utf-8")
    check_source_offer_contents(notice_text, offer_data)
    check_source_offer_contents(source_offer_md, offer_data)
    return {
        "ok": True,
        "lgpl_distributions": sorted(offer_data["lgpl_3_0_only"].keys()),
        "mpl_distributions": sorted(offer_data["mpl_2_0"].keys()),
    }


def verify_threat_notes(root: Path = ROOT) -> dict:
    threat_path = root / "docs" / "threat-notes.md"
    if not threat_path.is_file():
        raise ValueError("missing docs/threat-notes.md")
    text = threat_path.read_text(encoding="utf-8")
    readme = (root / "README.md").read_text(encoding="utf-8")
    required_phrases = (
        "SO_PEERCRED",
        "boot_id",
        "timens_offsets",
        "certificatePem",
        "trust: pinned",
        "SCM_RIGHTS",
        "DIGEST_UID_BASE",
        "0014",
        "0022",
        "no copy remains reachable through this record",
    )
    for phrase in required_phrases:
        if phrase not in text:
            raise ValueError(f"docs/threat-notes.md missing required trust-boundary term: {phrase}")
    if "docs/threat-notes.md" not in readme:
        raise ValueError("README.md does not reference docs/threat-notes.md")
    return {"ok": True, "checked_terms": len(required_phrases)}


PRIVATE_ENV_FILE_RE = re.compile(r"\b[a-z0-9]+(?:-[a-z0-9]+)+_private\b")
DEV_KEY_ID_RE = re.compile(r"\bdev-(?:assertion|lifecycle)-[0-9]+\b")


def scan_text_for_residue_and_terminology(
    rel_path: str, text: str, deployment_patterns: list[tuple[re.Pattern[str], str]] | tuple = (),
    allowed: tuple[dict[str, str], ...] = (), used: set[int] | None = None,
) -> list[str]:
    violations: list[str] = []
    allowed_ips = RFC1918_FIXTURE_VALUES.get(rel_path, set())

    for lineno, line in enumerate(text.splitlines(), 1):
        for match in IP_PATTERN.finditer(line):
            if rel_path == p_self:
                break
            literal = match.group(0)
            try:
                addr = ipaddress.ip_address(literal)
            except ValueError:
                continue
            if any(addr in net for net in RFC1918_NETWORKS) and literal not in allowed_ips:
                violations.append(f"{rel_path}:{lineno}: private IPv4 literal (use 192.0.2.x, 198.51.100.x or 203.0.113.x)")

        # Domain and path tokens are not echoed either (a CI log is not the place for them): the class and the place.
        for _name in residue_patterns.disallowed_domains(line):
            violations.append(f"{rel_path}:{lineno}: real domain name (use example.com, .test or .invalid)")
        for label, _token in residue_patterns.disallowed_paths(line):
            violations.append(f"{rel_path}:{lineno}: {label} (use /home/operator or /srv/example)")
        if PRIVATE_ENV_FILE_RE.search(line):
            violations.append(f"{rel_path}:{lineno}: private environment file name")
        if DEV_KEY_ID_RE.search(line):
            violations.append(f"{rel_path}:{lineno}: DEV key id")
        # The deployment set's matches are never echoed: the label and the place only.
        for pattern, label in deployment_patterns:
            if pattern.search(line):
                line_hash = hashlib.sha256(line.encode("utf-8")).hexdigest()
                hit = [i for i, e in enumerate(allowed)
                       if e["path"] == rel_path and e["label"] == label and e["line_sha256"] == line_hash]
                if hit:
                    if used is not None:
                        used.update(hit)
                    continue
                violations.append(f"{rel_path}:{lineno}: deployment identifier ({label})")

        if rel_path not in SCANNER_SELF_PATHS and rel_path not in LEGACY_STAMP_REJECTION_PATHS:
            if re.search(r"\bclawboard\b", line, re.IGNORECASE):
                violations.append(f"{rel_path}:{lineno}: retired branding ClawBoard")

    return violations


def verify_residue_and_terminology(root: Path = ROOT) -> dict:
    if (root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            check=True,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=30,
        )
        tracked = sorted(p.decode("utf-8") for p in proc.stdout.split(b"\0") if p)
    else:
        tracked = sorted(
            p.relative_to(root).as_posix()
            for p in root.rglob("*")
            if (p.is_file() or p.is_symlink())
            and ".git" not in p.relative_to(root).parts
            and p.relative_to(root).as_posix() != residue_patterns.LOCAL_PATTERNS_NAME
        )
    deployment_patterns, deployment_source = residue_patterns.load_deployment_patterns(root)
    violations: list[str] = []
    checked = 0
    # Exceptions apply only to a class the loaded deployment set defines (they are exceptions to ITS labels), so a run
    # without the set, or with a set that lacks the label, is unchanged; with the label present, an unused entry is stale.
    loaded_labels = {label for _pattern, label in deployment_patterns}
    allowed = tuple(e for e in ALLOWED_RESIDUE_EXCEPTIONS if e["label"] in loaded_labels)
    used: set[int] = set()
    for rel in tracked:
        path = root / rel
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix.lower() in BINARY_SUFFIXES:
            continue
        raw = path.read_bytes()
        exemption = archive_exemption(rel, raw)
        if exemption == "exempt":
            continue
        if exemption is not None:
            violations.append(exemption)
            continue
        if b"\x00" in raw:
            line = raw.count(b"\n", 0, raw.index(b"\x00")) + 1
            violations.append(f"{rel}:{line}: NUL byte in text file")
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            line = raw.count(b"\n", 0, exc.start) + 1
            violations.append(f"{rel}:{line}: undecodable UTF-8 byte at offset {exc.start}")
            continue
        checked += 1
        violations.extend(scan_text_for_residue_and_terminology(rel, text, deployment_patterns, allowed, used))

    for i, entry in enumerate(allowed):
        if i not in used:
            violations.append(f"{entry['path']}: stale allowed exception (class {entry['label']}): matches no line")
    if violations:
        raise ValueError(
            "Residue/terminology violations (deployment pattern set: " + deployment_source + "):\n"
            + "\n".join(violations)
        )
    return {
        "ok": True,
        "checked_files": checked,
        "violations": violations,
        "deployment_patterns": deployment_source,
        "deployment_pattern_count": len(deployment_patterns),
        "allowed_exceptions": [{"path": e["path"], "label": e["label"]} for e in allowed],
        "declared_exceptions": len(ALLOWED_RESIDUE_EXCEPTIONS),
    }


PUBLIC_ALLOWLIST_PATH = ".relaybrain-public-allowlist"
PRIVATE_EXCLUDED_PATHS = frozenset({"AGENTS.md", ".gitea/workflows/ci.yml"})


def verify_public_allowlist(root: Path = ROOT) -> dict:
    """Enforce exact parity between .relaybrain-public-allowlist and tracked files (matching publish-to-github.sh)."""
    if not (root / ".git").exists():
        return {"ok": True, "checked": False, "reason": "non-git tree"}
    allowlist_file = root / PUBLIC_ALLOWLIST_PATH
    if not allowlist_file.is_file():
        raise ValueError(f"Missing public allowlist: {PUBLIC_ALLOWLIST_PATH}")
    policy = allowlist_file.read_text(encoding="utf-8").splitlines()
    if not policy:
        raise ValueError("Allowlist is empty")
    if any(not p or p != p.strip() for p in policy):
        raise ValueError("Allowlist contains blank or untrimmed lines")
    if len(policy) != len(set(policy)):
        raise ValueError("Allowlist contains duplicate entries")
    proc = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        check=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=30,
    )
    actual = [p.decode("utf-8") for p in proc.stdout.split(b"\0") if p]
    policy_set = set(policy)
    actual_set = set(actual)
    forbidden = sorted(
        p for p in policy if p in PRIVATE_EXCLUDED_PATHS or p.startswith(".gitea/") or p.startswith(".git/")
    )
    if forbidden:
        raise ValueError(f"Allowlist contains forbidden private path(s): {forbidden}")
    missing_from_tree = sorted(policy_set - actual_set)
    if missing_from_tree:
        raise ValueError(f"Allowlisted path(s) missing from source tree: {missing_from_tree}")
    unclassified = sorted((actual_set - policy_set) - PRIVATE_EXCLUDED_PATHS)
    if unclassified:
        raise ValueError(f"Unclassified path(s) in source tree (add to allowlist or private exclusions): {unclassified}")
    expected = [p for p in actual if p not in PRIVATE_EXCLUDED_PATHS]
    if policy != expected:
        raise ValueError("Allowlist order does not match git ls-files order")
    return {"ok": True, "checked": True, "entries": len(policy)}


def verify_all(root: Path = ROOT) -> dict:
    wheel = verify_wheel_and_native_libraries(root)
    images = verify_image_sboms(root)
    pgvector = verify_pgvector_image_pin(root)
    llamacpp = verify_llamacpp_image_pin(root)
    installer_images = verify_installer_images_and_inventories(root)
    source_offer = verify_source_offer(root)
    threat_notes = verify_threat_notes(root)
    residue = verify_residue_and_terminology(root)
    allowlist = verify_public_allowlist(root)
    return {
        "ok": True,
        "allowlist": allowlist,
        "wheel": wheel,
        "images": images,
        "pgvector": pgvector,
        "llamacpp": llamacpp,
        "installer_images": installer_images,
        "source_offer": source_offer,
        "threat_notes": threat_notes,
        "residue": residue,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify RelayBrain N8 publication pack")
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root")
    args = parser.parse_args()
    try:
        report = verify_all(args.root.resolve())
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    # One plain status line on stderr (stdout stays JSON), so a CI log always shows which set the pass used.
    residue = report["residue"]
    if residue["deployment_patterns"] == residue_patterns.NOT_LOADED:
        print("residue gate: " + str(residue["declared_exceptions"])
              + " allowed exception(s) declared, none applied (deployment set not loaded)", file=sys.stderr)
        print("WARNING: residue gate passed WITHOUT the deployment pattern set (" + residue_patterns.NOT_LOADED
              + "); only the generic classes were checked.", file=sys.stderr)
    else:
        print("residue gate: " + str(len(residue["allowed_exceptions"])) + " allowed exception(s): "
              + "; ".join(e["path"] + ", class " + e["label"] for e in residue["allowed_exceptions"]),
              file=sys.stderr)
        print("residue gate: deployment pattern set loaded (" + str(residue["deployment_pattern_count"])
              + " patterns, " + residue["deployment_patterns"] + "); generic classes checked too.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
