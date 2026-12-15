"""N8 Licence, Images, SBOM, Source Offer, Threat Notes and Residue/Terminology Gate tests.

Covers:
1. Wheel + bundled native libraries (psycopg-binary/libpq, pypdfium2, pillow, lxml, cryptography)
   licence review and SBOM completeness.
2. Per-image SBOM verification for relaybrain, relaybrain-clockd, relaybrain-digest, and
   digest-pinned pgvector.
3. NOTICE + source-offer.json + docs/source-offer.md LGPL-3.0-only (psycopg/psycopg-pool/psycopg-binary)
   and MPL-2.0 (certifi/tqdm) source offer completeness.
4. Refusal of any GPL/AGPL/SSPL licence in wheel or image SBOMs.
5. Threat notes and repository-wide residue and terminology gate (0 violations across git ls-files).
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_verifier():
    script_path = ROOT / "scripts" / "verify_n8_publication_pack.py"
    if not script_path.is_file():
        raise FileNotFoundError(f"Missing N8 verifier script: {script_path}")
    spec = importlib.util.spec_from_file_location("verify_n8_publication_pack", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(ROOT / "scripts"))
    return module


class TestWheelAndNativeLibraryLicences(unittest.TestCase):
    def test_wheel_sbom_and_bundled_native_library_reviews_are_complete(self):
        verifier = load_verifier()
        report = verifier.verify_wheel_and_native_libraries(ROOT)
        self.assertTrue(report["ok"])
        self.assertEqual(report["wheel_distributions"], 79)
        self.assertGreaterEqual(report["reviewed_native_libraries"], 36)

        review_data = json.loads((ROOT / "deployment" / "sbom" / "native-libraries-review.json").read_text(encoding="utf-8"))
        libraries = review_data["libraries"]
        for required_key in (
            "psycopg_binary.libs/libpq-e9b5c9ac.so.5.18",
            "psycopg_binary.libs/libssl-8bd944e8.so.3",
            "psycopg_binary.libs/libcrypto-2d1629ee.so.3",
            "psycopg_binary.libs/libgssapi_krb5-497db0c6.so.2.2",
            "pypdfium2_raw/libpdfium.so",
            "pillow.libs/libopenjp2-b07f72ad.so.2.5.4",
            "pillow.libs/libtiff-fc87e79d.so.6.2.0",
            "pillow.libs/libwebp-51b0b3f7.so.7.2.0",
            "lxml/etree.cpython-312-x86_64-linux-gnu.so",
            "cryptography/hazmat/bindings/_rust.abi3.so",
        ):
            with self.subTest(library=required_key):
                self.assertIn(required_key, libraries)
                entry = libraries[required_key]
                self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$")
                self.assertTrue(entry["license"].strip())
                self.assertTrue(entry["upstream"].strip())
                self.assertTrue(entry["review"].strip())

    def test_unreviewed_or_hash_mismatched_bundled_native_library_is_refused(self):
        verifier = load_verifier()
        review_data = json.loads((ROOT / "deployment" / "sbom" / "native-libraries-review.json").read_text(encoding="utf-8"))
        wheel_sbom = json.loads((ROOT / "deployment" / "sbom" / "sbom.wheel.json").read_text(encoding="utf-8"))
        digest_sbom = json.loads((ROOT / "deployment" / "digester" / "sbom.digest.json").read_text(encoding="utf-8"))

        # Missing review entry for libpq must be refused
        missing_libpq = copy.deepcopy(review_data)
        del missing_libpq["libraries"]["psycopg_binary.libs/libpq-e9b5c9ac.so.5.18"]
        with self.assertRaisesRegex(ValueError, r"unreviewed bundled native library.*libpq"):
            verifier.check_native_library_review(missing_libpq, [wheel_sbom, digest_sbom])

        # Empty/unreviewed license field on a native library must be refused
        blank_lic = copy.deepcopy(review_data)
        blank_lic["libraries"]["pypdfium2_raw/libpdfium.so"]["license"] = "UNREVIEWED"
        with self.assertRaisesRegex(ValueError, r"unreviewed|invalid.*native library.*libpdfium"):
            verifier.check_native_library_review(blank_lic, [wheel_sbom, digest_sbom])

        # Hash mismatch between SBOM and review manifest must be refused
        tampered_hash = copy.deepcopy(review_data)
        tampered_hash["libraries"]["psycopg_binary.libs/libpq-e9b5c9ac.so.5.18"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, r"sha256 mismatch.*libpq"):
            verifier.check_native_library_review(tampered_hash, [wheel_sbom, digest_sbom])


class TestPerImageSbomsAndPgvectorPin(unittest.TestCase):
    def test_all_image_sboms_and_digest_policies_verify(self):
        verifier = load_verifier()
        report = verifier.verify_image_sboms(ROOT)
        self.assertTrue(report["ok"])
        for image_key in ("relaybrain", "relaybrain-clockd", "relaybrain-digest", "pgvector", "llamacpp"):
            self.assertIn(image_key, report["images"])

        # Digester policy exists at both root and deployment/digester/ and is byte-identical
        root_policy = (ROOT / "dependency-policy.digest.json").read_bytes()
        deploy_policy = (ROOT / "deployment" / "digester" / "dependency-policy.digest.json").read_bytes()
        self.assertEqual(root_policy, deploy_policy)

        # Digester SBOM exists at both deployment/digester/sbom.digest.json and deployment/sbom/sbom.digest.json
        digester_sbom_bytes = (ROOT / "deployment" / "digester" / "sbom.digest.json").read_bytes()
        sbom_dir_bytes = (ROOT / "deployment" / "sbom" / "sbom.digest.json").read_bytes()
        self.assertEqual(digester_sbom_bytes, sbom_dir_bytes)

        digest_sbom = json.loads(digester_sbom_bytes.decode("utf-8"))
        comp_names = {c["name"] for c in digest_sbom["components"]}
        for expected in (
            "lxml",
            "pillow",
            "pypdfium2",
            "python-docx",
            "tesseract-ocr",
            "tesseract-ocr-eng",
            "tesseract-ocr-pol",
            "ffmpeg",
            "libpdfium",
        ):
            self.assertIn(expected, comp_names)

        clockd_sbom = json.loads((ROOT / "deployment" / "sbom" / "sbom.clockd.json").read_text(encoding="utf-8"))
        probe_sha = hashlib.sha256((ROOT / "scripts" / "clock_probe.c").read_bytes()).hexdigest()
        clock_probe_comp = next(c for c in clockd_sbom["components"] if c["name"] == "clock_probe")
        self.assertEqual(clock_probe_comp["hashes"], [{"alg": "SHA-256", "content": probe_sha}])

    def test_pgvector_image_is_digest_pinned_and_unpinned_is_refused(self):
        verifier = load_verifier()
        pin_report = verifier.verify_pgvector_image_pin(ROOT)
        self.assertTrue(pin_report["ok"])
        self.assertIn("@sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a", pin_report["pin"])

        for bad_pin in (
            "pgvector/pgvector:0.8.7-pg16",
            "pgvector/pgvector:latest",
            "pgvector/pgvector:0.7.4-pg16@sha256:" + "f" * 64,
            "pgvector/pgvector:0.8.7-pg16@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ):
            with self.subTest(bad_pin=bad_pin), self.assertRaisesRegex(ValueError, r"pgvector.*pin|digest|version"):
                verifier.validate_pgvector_pin_value(bad_pin, expected_pin=pin_report["pin"])

    def test_llamacpp_image_is_digest_pinned_and_unpinned_is_refused(self):
        verifier = load_verifier()
        pin_report = verifier.verify_llamacpp_image_pin(ROOT)
        self.assertTrue(pin_report["ok"])
        self.assertIn("@sha256:472fde764c6c0d48d76f6563aeef68fedb7bb3514b2e2b5b71997cae26412ccb", pin_report["pin"])
        for bad_pin in (
            "ghcr.io/ggml-org/llama.cpp:server",
            "ghcr.io/ggml-org/llama.cpp:server@sha256:" + "0" * 64,
        ):
            with self.subTest(bad_pin=bad_pin), self.assertRaisesRegex(ValueError, r"llamacpp.*pin|digest"):
                verifier.validate_llamacpp_pin_value(bad_pin, expected_pin=pin_report["pin"])

    def test_dockerfile_and_sbom_base_image_mismatch_is_refused(self):
        verifier = load_verifier()
        import shutil
        with tempfile.TemporaryDirectory(prefix="rb-n8-base-mismatch-") as td:
            tmp_root = Path(td)
            for rel in ("deployment", "dependency-policy.digest.json", "scripts"):
                src = ROOT / rel
                if src.is_dir():
                    shutil.copytree(src, tmp_root / rel)
                else:
                    shutil.copy2(src, tmp_root / rel)
            (tmp_root / "Dockerfile.digest").write_text(
                "FROM python:3.12-slim-bookworm@sha256:" + ("0" * 64) + "\n",
                encoding="utf-8",
            )
            shutil.copy2(ROOT / "Dockerfile", tmp_root / "Dockerfile")
            (tmp_root / "src" / "relaybrain" / "foundation").mkdir(parents=True)
            shutil.copy2(ROOT / "src" / "relaybrain" / "installer.py", tmp_root / "src" / "relaybrain" / "installer.py")
            shutil.copy2(ROOT / "src" / "relaybrain" / "foundation" / "embedding_models.py", tmp_root / "src" / "relaybrain" / "foundation" / "embedding_models.py")
            with self.assertRaisesRegex(ValueError, r"base_image mismatch"):
                verifier.verify_image_sboms(tmp_root)


class TestNoticeAndSourceOffer(unittest.TestCase):
    def test_notice_and_source_offer_cover_lgpl_and_mpl_distributions(self):
        verifier = load_verifier()
        report = verifier.verify_source_offer(ROOT)
        self.assertTrue(report["ok"])
        self.assertEqual(set(report["lgpl_distributions"]), {"psycopg", "psycopg-pool", "psycopg-binary"})
        self.assertEqual(set(report["mpl_distributions"]), {"certifi", "tqdm"})
        self.assertTrue((ROOT / "docs" / "source-offer.md").is_file())
        self.assertTrue((ROOT / "deployment" / "sbom" / "source-offer.json").is_file())

    def test_missing_lgpl_or_mpl_source_offer_is_refused(self):
        verifier = load_verifier()
        notice_text = (ROOT / "NOTICE").read_text(encoding="utf-8")
        offer_data = json.loads((ROOT / "deployment" / "sbom" / "source-offer.json").read_text(encoding="utf-8"))

        # Missing LGPL sdist hash in NOTICE or source-offer.json must fail
        broken_lgpl_notice = notice_text.replace("psycopg_c-3.3.6.tar.gz", "missing-tarball")
        with self.assertRaisesRegex(ValueError, r"LGPL.*source offer|psycopg_c-3\.3\.6\.tar\.gz"):
            verifier.check_source_offer_contents(broken_lgpl_notice, offer_data)

        broken_lgpl_json = copy.deepcopy(offer_data)
        del broken_lgpl_json["lgpl_3_0_only"]["psycopg-binary"]
        with self.assertRaisesRegex(ValueError, r"LGPL.*source offer.*psycopg-binary"):
            verifier.check_source_offer_contents(notice_text, broken_lgpl_json)

        # Missing MPL-2.0 source pointer in NOTICE or source-offer.json must fail
        broken_mpl_notice = notice_text.replace("https://pypi.org/project/tqdm/4.70.1/", "")
        with self.assertRaisesRegex(ValueError, r"MPL-2\.0.*source pointer|tqdm"):
            verifier.check_source_offer_contents(broken_mpl_notice, offer_data)

        broken_mpl_json = copy.deepcopy(offer_data)
        del broken_mpl_json["mpl_2_0"]["certifi"]
        with self.assertRaisesRegex(ValueError, r"MPL-2\.0.*source pointer.*certifi"):
            verifier.check_source_offer_contents(notice_text, broken_mpl_json)


class TestShippedImagesAreAllInThePack(unittest.TestCase):
    """F1-F4 of the N8 verdict: the gateway image, ffmpeg and the base layers."""

    @staticmethod
    def _manifest():
        return json.loads((ROOT / "deployment" / "sbom" / "images-manifest.json").read_text(encoding="utf-8"))

    def test_every_installer_image_constant_has_a_manifest_entry(self):
        verifier = load_verifier()
        references = verifier.installer_image_references(ROOT)
        self.assertEqual(set(references["pins"]), {"PG_IMAGE", "GATEWAY_IMAGE", "LLAMACPP_IMAGE", "CODEMAP_QDRANT_IMAGE"})
        self.assertEqual({service for service, _, _ in references["builds"]},
                         {"relaybrain-api", "relaybrain-lifecycle", "relaybrain-ingest", "relaybrain-digest"})
        verifier.check_installer_images_in_manifest(references, self._manifest())
        report = verifier.verify_installer_images_and_inventories(ROOT)
        self.assertTrue(report["ok"])
        self.assertIn("gateway", report["inventory_packages"])

    def test_removing_any_manifest_image_entry_fails_the_check(self):
        verifier = load_verifier()
        references = verifier.installer_image_references(ROOT)
        for key in ("gateway", "pgvector", "llamacpp", "codemap-qdrant", "relaybrain", "relaybrain-digest"):
            manifest = self._manifest()
            del manifest["images"][key]
            with self.assertRaisesRegex(ValueError, r"no images-manifest\.json (entry|target)", msg=key):
                verifier.check_installer_images_in_manifest(references, manifest)
        manifest = self._manifest()
        manifest["images"]["relaybrain"]["targets"].remove("relaybrain-ingest")
        with self.assertRaisesRegex(ValueError, "relaybrain-ingest"):
            verifier.check_installer_images_in_manifest(references, manifest)

    def test_a_new_installer_image_constant_without_an_entry_fails_the_tree_check(self):
        verifier = load_verifier()
        import shutil
        with tempfile.TemporaryDirectory(prefix="rb-n8-new-image-") as td:
            tmp_root = Path(td)
            shutil.copytree(ROOT / "deployment", tmp_root / "deployment")
            (tmp_root / "src" / "relaybrain" / "foundation").mkdir(parents=True)
            shutil.copy2(ROOT / "src" / "relaybrain" / "foundation" / "embedding_models.py",
                         tmp_root / "src" / "relaybrain" / "foundation" / "embedding_models.py")
            shutil.copy2(ROOT / "NOTICE", tmp_root / "NOTICE")
            (tmp_root / "docs").mkdir()
            shutil.copy2(ROOT / "docs" / "source-offer.md", tmp_root / "docs" / "source-offer.md")
            installer = (ROOT / "src" / "relaybrain" / "installer.py").read_text(encoding="utf-8")
            (tmp_root / "src" / "relaybrain" / "installer.py").write_text(
                installer + "\nCACHE_IMAGE = \"redis:7-alpine@sha256:" + "0" * 64 + "\"\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, r"CACHE_IMAGE .* has no images-manifest\.json entry"):
                verifier.verify_installer_images_and_inventories(tmp_root)

    def test_every_shipped_image_has_a_full_package_inventory_bound_to_its_pin(self):
        verifier = load_verifier()
        manifest = self._manifest()
        for key, spec in manifest["images"].items():
            if "unit" in spec:
                continue
            inventory = json.loads((ROOT / spec["package_inventory"]).read_text(encoding="utf-8"))
            self.assertGreater(verifier.check_package_inventory(inventory, spec, key, spec["package_inventory"]), 20, key)
            broken = copy.deepcopy(spec)
            if broken.get("base_image"):
                broken["base_image"] = broken["base_image"][:-1] + "0"
            else:
                broken["image_pin"] = broken["image_pin"][:-1] + "0"
            with self.assertRaisesRegex(ValueError, "inventory image mismatch"):
                verifier.check_package_inventory(inventory, broken, key, "x")
            empty = copy.deepcopy(inventory)
            empty["components"] = []
            with self.assertRaisesRegex(ValueError, "no packages"):
                verifier.check_package_inventory(empty, spec, key, "x")
        digest = json.loads((ROOT / manifest["images"]["relaybrain-digest"]["package_inventory"]).read_text(encoding="utf-8"))
        names = {c["name"] for c in digest["components"]}
        self.assertTrue({"ffmpeg", "bash", "coreutils"} <= names)

    def test_manifest_image_without_an_inventory_is_refused(self):
        verifier = load_verifier()
        import shutil
        with tempfile.TemporaryDirectory(prefix="rb-n8-no-inventory-") as td:
            tmp_root = Path(td)
            shutil.copytree(ROOT / "deployment", tmp_root / "deployment")
            (tmp_root / "src" / "relaybrain" / "foundation").mkdir(parents=True)
            for rel in ("installer.py", "foundation/embedding_models.py"):
                shutil.copy2(ROOT / "src" / "relaybrain" / rel, tmp_root / "src" / "relaybrain" / rel)
            shutil.copy2(ROOT / "NOTICE", tmp_root / "NOTICE")
            (tmp_root / "docs").mkdir()
            shutil.copy2(ROOT / "docs" / "source-offer.md", tmp_root / "docs" / "source-offer.md")
            path = tmp_root / "deployment" / "sbom" / "images-manifest.json"
            manifest = json.loads(path.read_text(encoding="utf-8"))
            del manifest["images"]["gateway"]["package_inventory"]
            path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "gateway has no package_inventory"):
                verifier.verify_installer_images_and_inventories(tmp_root)

    def test_notice_or_manifest_digest_that_differs_from_the_installer_pin_fails(self):
        verifier = load_verifier()
        references = verifier.installer_image_references(ROOT)
        manifest = self._manifest()
        texts = {name: (ROOT / rel).read_text(encoding="utf-8") for name, rel in (
            ("NOTICE", "NOTICE"), ("docs/source-offer.md", "docs/source-offer.md"),
            ("deployment/sbom/source-offer.json", "deployment/sbom/source-offer.json"))}
        verifier.check_pin_digests_agree(references, manifest, texts)
        pg = references["pins"]["PG_IMAGE"]
        digest = pg.split("@sha256:")[1]
        planted = dict(texts, NOTICE=texts["NOTICE"].replace(digest, "f1447071" + digest[8:]))
        with self.assertRaisesRegex(ValueError, r"NOTICE cites pgvector/pgvector:0\.8\.7-pg16 at sha256:f1447071"):
            verifier.check_pin_digests_agree(references, manifest, planted)
        gw = references["pins"]["GATEWAY_IMAGE"].split("@sha256:")[1]
        planted = dict(texts, **{"docs/source-offer.md": texts["docs/source-offer.md"].replace(gw, "0" * 64)})
        with self.assertRaisesRegex(ValueError, "docs/source-offer.md cites nginx:1.27-alpine"):
            verifier.check_pin_digests_agree(references, manifest, planted)
        broken = copy.deepcopy(manifest)
        broken["images"]["gateway"]["repo_digest"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(ValueError, "repo_digest of gateway"):
            verifier.check_pin_digests_agree(references, broken, texts)
        with self.assertRaisesRegex(ValueError, "NOTICE does not cite the installer pin of PG_IMAGE"):
            verifier.check_pin_digests_agree(references, manifest, dict(texts, NOTICE=texts["NOTICE"].replace(pg, "")))

    def test_source_offer_names_the_ffmpeg_exception_and_the_gateway_image(self):
        verifier = load_verifier()
        md = (ROOT / "docs" / "source-offer.md").read_text(encoding="utf-8")
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        offer = json.loads((ROOT / "deployment" / "sbom" / "source-offer.json").read_text(encoding="utf-8"))
        self.assertNotIn("All GPL, AGPL, and SSPL components are strictly refused", md)
        self.assertIn("with exactly one named exception", md)
        for token in ("apt-get source ffmpeg=7:5.1.9-0+deb12u1",
                      offer["gpl_2_0_or_later_separate_process"]["ffmpeg"]["source_files"]["ffmpeg_5.1.9.orig.tar.xz"],
                      "## 6. Base Layers of Shipped Images", "packages.gateway.json"):
            self.assertIn(token, md)
        verifier.check_source_offer_contents(notice, offer)
        for needle, label in (("7:5.1.9-0+deb12u1", "ffmpeg"), ("nginx:1.27-alpine@sha256:", "gateway")):
            with self.assertRaisesRegex(ValueError, "missing source offer token"):
                verifier.check_source_offer_contents(notice.replace(needle, "removed"), offer)
        broken = copy.deepcopy(offer)
        del broken["gpl_2_0_or_later_separate_process"]["ffmpeg"]
        with self.assertRaisesRegex(ValueError, "ffmpeg block"):
            verifier.check_source_offer_contents(notice, broken)
        broken = copy.deepcopy(offer)
        del broken["gateway_image"]
        with self.assertRaisesRegex(ValueError, "gateway_image"):
            verifier.check_source_offer_contents(notice, broken)

    def test_source_offer_base_layers_match_images_manifest_inventories(self):
        verifier = load_verifier()
        import shutil
        with tempfile.TemporaryDirectory(prefix="rb-n8-base-inv-") as td:
            tmp_root = Path(td)
            shutil.copytree(ROOT / "deployment", tmp_root / "deployment")
            (tmp_root / "src" / "relaybrain" / "foundation").mkdir(parents=True)
            for rel in ("installer.py", "foundation/embedding_models.py"):
                shutil.copy2(ROOT / "src" / "relaybrain" / rel, tmp_root / "src" / "relaybrain" / rel)
            shutil.copy2(ROOT / "NOTICE", tmp_root / "NOTICE")
            (tmp_root / "docs").mkdir()
            shutil.copy2(ROOT / "docs" / "source-offer.md", tmp_root / "docs" / "source-offer.md")
            offer_path = tmp_root / "deployment" / "sbom" / "source-offer.json"
            offer = json.loads(offer_path.read_text(encoding="utf-8"))
            self.assertIn("codemap-qdrant", offer["base_layers"]["inventories"])
            del offer["base_layers"]["inventories"]["codemap-qdrant"]
            offer_path.write_text(json.dumps(offer), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, r"base_layers\.inventories does not match"):
                verifier.verify_installer_images_and_inventories(tmp_root)


class TestGplAgplSsplRefusal(unittest.TestCase):
    def test_any_gpl_agpl_or_sspl_component_in_any_sbom_is_refused(self):
        verifier = load_verifier()
        wheel_sbom = json.loads((ROOT / "deployment" / "sbom" / "sbom.wheel.json").read_text(encoding="utf-8"))
        verifier.check_sbom_no_copyleft(wheel_sbom, label="sbom.wheel.json")

        for forbidden_lic, pkg_name in (
            ("GPL-3.0-only", "pymupdf"),
            ("GPL-2.0-only", "poppler-utils"),
            ("AGPL-3.0-or-later", "ghostscript"),
            ("SSPL-1.0", "mongodb-sspl"),
            ("MIT OR GPL-2.0-only", "dual-gpl-pkg"),
        ):
            with self.subTest(license=forbidden_lic, package=pkg_name):
                mutated = copy.deepcopy(wheel_sbom)
                mutated["components"].append(
                    {
                        "type": "library",
                        "bom-ref": f"pkg:pypi/{pkg_name}@1.0.0",
                        "name": pkg_name,
                        "version": "1.0.0",
                        "licenses": [{"license": {"id": forbidden_lic}}],
                    }
                )
                with self.assertRaisesRegex(ValueError, r"refused copyleft licence.*(GPL|AGPL|SSPL)"):
                    verifier.check_sbom_no_copyleft(mutated, label="test-sbom")

        # Stripping the separate-process exception from ffmpeg in sbom.digest.json must also be refused
        digest_sbom = json.loads((ROOT / "deployment" / "digester" / "sbom.digest.json").read_text(encoding="utf-8"))
        tampered = copy.deepcopy(digest_sbom)
        for comp in tampered["components"]:
            if comp.get("name") == "ffmpeg":
                comp["properties"] = [{"name": "relaybrain:dependency-purpose", "value": "os-runtime"}]
        with self.assertRaisesRegex(ValueError, r"refused copyleft licence.*GPL"):
            verifier.check_sbom_no_copyleft(tampered, label="sbom.digest.json")


class TestThreatNotesAndResidueTerminologyGates(unittest.TestCase):
    def test_threat_notes_document_all_four_trust_boundaries(self):
        verifier = load_verifier()
        report = verifier.verify_threat_notes(ROOT)
        self.assertTrue(report["ok"])
        self.assertTrue((ROOT / "docs" / "threat-notes.md").is_file())

    def test_repository_residue_and_terminology_gate_has_zero_violations(self):
        verifier = load_verifier()
        report = verifier.verify_residue_and_terminology(ROOT)
        self.assertTrue(report["ok"], report.get("violations"))
        self.assertEqual(report["violations"], [])
        self.assertGreaterEqual(report["checked_files"], 350)

    def test_only_the_recorded_docx_fixture_is_exempt_from_the_text_scan(self):
        # The .docx fixture is exempt by exact path AND sha256; a .docx elsewhere, or the fixture with other bytes, is
        # not exempt and fails the gate.
        verifier = load_verifier()
        rel = "tests/fixtures/digest/polish.docx"
        raw = (ROOT / rel).read_bytes()
        self.assertNotIn(".docx", verifier.BINARY_SUFFIXES)
        self.assertEqual(verifier.archive_exemption(rel, raw), "exempt")
        self.assertIsNone(verifier.archive_exemption("tests/fixtures/digest/other.docx", raw))
        self.assertIn("exempt archive changed", verifier.archive_exemption(rel, raw + b"\0"))

        def gate(files):
            with tempfile.TemporaryDirectory() as tmp:
                for name, data in files.items():
                    (Path(tmp) / name).parent.mkdir(parents=True, exist_ok=True)
                    (Path(tmp) / name).write_bytes(data)
                return verifier.verify_residue_and_terminology(Path(tmp))

        self._clean_env(verifier.residue_patterns)
        self.assertTrue(gate({rel: raw})["ok"])
        cases = {
            "the same bytes at another path": {"docs/other.docx": raw},
            "the fixture modified": {rel: raw[:-1] + bytes([raw[-1] ^ 1])},
        }
        for label, files in cases.items():
            with self.subTest(case=label):
                with self.assertRaisesRegex(ValueError, "NUL byte|exempt archive changed"):
                    gate(files)

    def _clean_env(self, rp):
        """Remove every residue-set variable for the test and restore them afterwards."""
        keys = (rp.ENV_PATTERNS, rp.ENV_PATTERNS_FILE, rp.ENV_REQUIRED)
        saved = {k: os.environ.pop(k, None) for k in keys}

        def restore():
            for key, value in saved.items():
                os.environ.pop(key, None)
                if value is not None:
                    os.environ[key] = value

        self.addCleanup(restore)

    def test_residue_and_terminology_detector_refuses_injected_violations(self):
        verifier = load_verifier()
        probe = "residue-probe"
        # Synthetic values of each class, assembled at run time so this file's own lines carry none of them.
        for rel_path, bad_line, expected_pattern in (
            ("docs/README-test.md", "Broker is at 10.99.88.77:8000", r"private IPv4 literal"),
            ("docs/README-test.md", "The broker is at 10.99.88.77.", r"private IPv4 literal"),
            ("docs/README-test.md", "Mount /srv/" + "estate-probe/ci/secret", r"estate path"),
            ("docs/README-test.md", "HOME=/home/" + "probe-account", r"home path"),
            ("docs/README-test.md", "Copied from C:" + "\\Users\\probe\\work", r"user drive path"),
            ("docs/README-test.md", "Connect to internal." + probe + ".eu for tests", r"real domain name"),
            ("docs/README-test.md", "mail ops@" + probe + ".com", r"real domain name"),
            ("docs/README-test.md", "host x_core." + probe + ".eu", r"real domain name"),
            ("docs/README-test.md", "host core." + probe + ".eu-1", r"real domain name"),
            ("docs/README-test.md", "call core." + probe + ".eu(x)", r"real domain name"),
            ("docs/README-test.md", "env-file probe-" + "estate_private", r"private environment file"),
            ("src/relaybrain/example.py", "# Owned by ClawBoard project", r"retired.*ClawBoard"),
            ("src/relaybrain/installer.py", "EXTRA_IP = '10.99.88.77'", r"private IPv4 literal"),
        ):
            with self.subTest(rel_path=rel_path, bad_line=bad_line):
                violations = verifier.scan_text_for_residue_and_terminology(rel_path, bad_line)
                self.assertTrue(violations, f"Expected violation for {rel_path}: {bad_line}")
                self.assertRegex("; ".join(violations), expected_pattern)
                # Class and place only: no failure message carries the address, name or path it found.
                self.assertNotIn("10.99.88.77", "; ".join(violations))
                self.assertNotIn(probe, "; ".join(violations))
        # Documentation-range addresses (RFC 5737) and example hosts are what docs and fixtures use; they pass.
        for line in ("Broker is at 192.0.2.10:8000", "BROKER=198.51.100.10", "203.0.113.7 broker.example.invalid",
                     "issuer https://core.example.com/api", "HOME=/home/operator", "estate /srv/example/cas",
                     "upstream relayhall.example, db.test, x.localhost", "see https://pypi.org/project/certifi/",
                     "value = conn.info; self.app.run(); Path.home(); threading.local()",
                     "version 1.2.3.4.5 is not an address", "The documentation address is 192.0.2.10.",
                     "file deployment/dev-pg/compose.dev-pg.yml and postgresql.dev-pg.conf"):
            with self.subTest(line=line):
                self.assertEqual(verifier.scan_text_for_residue_and_terminology("docs/README-test.md", line), [])

    def test_the_gate_files_are_scanned_like_any_other_file(self):
        """Only the retired-brand check skips the scanners, and only the gate file itself skips the IPv4 class (its
        range constants and allowances); every other class reads them."""
        verifier = load_verifier()
        domain_line = "issuer https://core." + "residue-probe" + ".eu/api"
        home_line = "HOME=/home/" + "probe-account"
        address_line = "broker 10.77." + "66.55"
        for rel in sorted(verifier.SCANNER_SELF_PATHS | {verifier.p_self, "scripts/residue_patterns.py"}):
            with self.subTest(rel=rel):
                self.assertRegex("; ".join(verifier.scan_text_for_residue_and_terminology(rel, domain_line)),
                                 r"real domain name")
                self.assertRegex("; ".join(verifier.scan_text_for_residue_and_terminology(rel, home_line)),
                                 r"home path")
                address = verifier.scan_text_for_residue_and_terminology(rel, address_line)
                if rel == verifier.p_self:
                    self.assertEqual(address, [])
                else:
                    self.assertRegex("; ".join(address), r"private IPv4 literal")

    def test_vendor_and_placeholder_allowances_are_exact_dot_suffix_matches(self):
        verifier = load_verifier()
        rp = verifier.residue_patterns
        for name in ("pypi.org", "files.pypi.org", "www.gnu.org", "example.com", "a.example.com", "db.example.org"):
            with self.subTest(allowed=name):
                self.assertTrue(rp.domain_is_allowed(name))
        for name in ("evil" + "pypi.org", "not" + "gnu.org", "pypi.org.evil" + ".eu", "not" + "example.com",
                     "example.com.evil" + ".eu", "x" + "github.com"):
            with self.subTest(refused=name):
                self.assertFalse(rp.domain_is_allowed(name))
                self.assertEqual(rp.disallowed_domains("see " + name), [name])

    def test_deployment_pattern_set_comes_from_outside_the_tree_and_is_applied(self):
        """The deployment-specific set is never in the tree: it loads from the environment (or a file it names), its
        matches turn the gate red without echoing the value, and a malformed set is refused rather than ignored."""
        verifier = load_verifier()
        rp = verifier.residue_patterns
        self._clean_env(rp)
        planted = "zz-" + "operator-probe"
        line = "ssh " + planted + "@host"
        with tempfile.TemporaryDirectory() as tmp:
            patterns, source = rp.load_deployment_patterns(Path(tmp))
            self.assertEqual((patterns, source), ([], rp.NOT_LOADED))
            self.assertEqual(verifier.scan_text_for_residue_and_terminology("docs/x.md", line, patterns), [])

            os.environ[rp.ENV_PATTERNS] = json.dumps([[r"\bzz-operator-probe\b", "operator account"]])
            patterns, source = rp.load_deployment_patterns(Path(tmp))
            self.assertEqual(source, "env " + rp.ENV_PATTERNS)
            violations = verifier.scan_text_for_residue_and_terminology("docs/x.md", line, patterns)
            self.assertEqual(violations, ["docs/x.md:1: deployment identifier (operator account)"])
            self.assertNotIn(planted, "; ".join(violations))
            del os.environ[rp.ENV_PATTERNS]

            secret_file = Path(tmp) / "set.json"
            secret_file.write_text(json.dumps([[r"probe\.estate", "estate host"]]), encoding="utf-8")
            os.environ[rp.ENV_PATTERNS_FILE] = str(secret_file)
            patterns, source = rp.load_deployment_patterns(Path(tmp))
            self.assertEqual(source, "file " + rp.ENV_PATTERNS_FILE)
            self.assertEqual(len(patterns), 1)
            os.environ[rp.ENV_PATTERNS_FILE] = str(Path(tmp) / "absent.json")
            with self.assertRaises(rp.DeploymentPatternsRefused):
                rp.load_deployment_patterns(Path(tmp))
            del os.environ[rp.ENV_PATTERNS_FILE]

            for bad in ("not json", "[]", "{}", '[["only-one"]]', '[["(", "label"]]', '[["x", ""]]'):
                with self.subTest(bad=bad):
                    os.environ[rp.ENV_PATTERNS] = bad
                    with self.assertRaises(rp.DeploymentPatternsRefused):
                        rp.load_deployment_patterns(Path(tmp))

    def test_required_switch_makes_an_absent_or_empty_set_a_failure(self):
        """RELAYBRAIN_RESIDUE_PATTERNS_REQUIRED=1 (CI): an unset forge secret expands to "", which without the switch
        reads as "not configured"; with it, absent or empty fails. Off (unset, "" or "0"), absent passes as NOT LOADED."""
        verifier = load_verifier()
        rp = verifier.residue_patterns
        self._clean_env(rp)
        good = json.dumps([[r"\bzz-operator-probe\b", "operator account"]])
        with tempfile.TemporaryDirectory() as tmp:
            for off in (None, "", "0"):
                with self.subTest(required=off):
                    os.environ.pop(rp.ENV_REQUIRED, None)
                    if off is not None:
                        os.environ[rp.ENV_REQUIRED] = off
                    os.environ[rp.ENV_PATTERNS] = ""
                    self.assertEqual(rp.load_deployment_patterns(Path(tmp)), ([], rp.NOT_LOADED))
            os.environ[rp.ENV_REQUIRED] = "1"
            for patterns_value, file_value in (("", None), ("", ""), (None, None), (None, "")):
                with self.subTest(patterns=patterns_value, file=file_value):
                    for key, value in ((rp.ENV_PATTERNS, patterns_value), (rp.ENV_PATTERNS_FILE, file_value)):
                        os.environ.pop(key, None)
                        if value is not None:
                            os.environ[key] = value
                    with self.assertRaises(rp.DeploymentPatternsRefused):
                        rp.load_deployment_patterns(Path(tmp))
            os.environ.pop(rp.ENV_PATTERNS_FILE, None)
            os.environ[rp.ENV_PATTERNS] = good
            patterns, source = rp.load_deployment_patterns(Path(tmp))
            self.assertEqual((len(patterns), source), (1, "env " + rp.ENV_PATTERNS))
            os.environ[rp.ENV_REQUIRED] = "yes"
            with self.assertRaises(rp.DeploymentPatternsRefused):
                rp.load_deployment_patterns(Path(tmp))

    def _run_gate_cli(self, rp, **extra):
        env = {k: v for k, v in os.environ.items() if k not in (rp.ENV_PATTERNS, rp.ENV_PATTERNS_FILE, rp.ENV_REQUIRED)}
        env.update(extra)
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "verify_n8_publication_pack.py")],
            cwd=ROOT, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60, env=env,
        )

    def test_planted_value_of_each_class_turns_the_whole_tree_gate_red(self):
        """Self-proof on a temp copy of the tree: one synthetic value per class in a tracked file makes
        verify_residue_and_terminology fail and name the class without echoing the value; placeholders pass."""
        verifier = load_verifier()
        rp = verifier.residue_patterns
        self._clean_env(rp)
        planted = {
            "private IPv4 literal": ("broker 10.77." + "66.55:8940", "10.77." + "66.55"),
            "real domain name": ("issuer https://core." + "residue-probe" + ".eu/api", "residue-probe"),
            "home path": ("HOME=/home/" + "probe-account", "probe-account"),
            "estate path": ("estate /srv/" + "estate-probe/cas", "estate-probe"),
            "deployment identifier": ("owner zz-" + "operator-probe", "operator-probe"),
        }
        os.environ[rp.ENV_PATTERNS] = json.dumps([[r"\bzz-operator-probe\b", "operator account"]])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q", str(root)], check=True, stdin=subprocess.DEVNULL, timeout=30)
            doc = root / "docs" / "probe.md"
            doc.parent.mkdir()
            doc.write_text("Placeholders: 192.0.2.10, core.example.com, /home/operator, /srv/example.\n",
                           encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "docs/probe.md"], check=True,
                           stdin=subprocess.DEVNULL, timeout=30)
            self.assertTrue(verifier.verify_residue_and_terminology(root)["ok"])
            for label, (value, needle) in planted.items():
                with self.subTest(label=label):
                    doc.write_text("Placeholders: core.example.com.\n" + value + "\n", encoding="utf-8")
                    with self.assertRaises(ValueError) as caught:
                        verifier.verify_residue_and_terminology(root)
                    self.assertIn("docs/probe.md:2: " + label, str(caught.exception))
                    self.assertNotIn(needle, str(caught.exception))

    def _exception_fixture(self, text):
        """A synthetic exception for 'LICENSE' bound to the hash of the exact line text; the name is invented."""
        line = text.splitlines()[0]
        entry = {"path": "LICENSE", "label": "personal attribution",
                 "line_sha256": hashlib.sha256(line.encode("utf-8")).hexdigest()}
        patterns = [(re.compile(r"Example Person"), "personal attribution")]
        return entry, patterns

    def test_allowed_exception_is_bound_to_path_class_and_exact_line(self):
        verifier = load_verifier()
        text = "Copyright (c) 2026 Example Person\n"
        entry, patterns = self._exception_fixture(text)
        scan = verifier.scan_text_for_residue_and_terminology
        # without the exception the finding is reported (class and place, never the value)
        self.assertEqual(scan("LICENSE", text, patterns),
                         ["LICENSE:1: deployment identifier (personal attribution)"])
        # with it, exactly that finding is suppressed and recorded as used
        used: set[int] = set()
        self.assertEqual(scan("LICENSE", text, patterns, (entry,), used), [])
        self.assertEqual(used, {0})
        # the same text in another file still fails and the entry stays unused
        used = set()
        self.assertEqual(scan("docs/NOTICE.md", text, patterns, (entry,), used),
                         ["docs/NOTICE.md:1: deployment identifier (personal attribution)"])
        self.assertEqual(used, set())
        # a different class on that line still fails
        other = [(re.compile(r"Example Person"), "another class")]
        self.assertEqual(scan("LICENSE", text, other, (entry,), set()),
                         ["LICENSE:1: deployment identifier (another class)"])
        # a changed line no longer matches the hash: the finding fails again
        used = set()
        self.assertEqual(scan("LICENSE", "Copyright (c) 2027 Example Person\n", patterns, (entry,), used),
                         ["LICENSE:1: deployment identifier (personal attribution)"])
        self.assertEqual(used, set())
        # a second, differently worded finding in the same file is not covered
        self.assertEqual(scan("LICENSE", text + "Maintained by Example Person\n", patterns, (entry,), set()),
                         ["LICENSE:2: deployment identifier (personal attribution)"])

    def test_tree_gate_lists_the_exception_and_a_stale_one_fails(self):
        verifier = load_verifier()
        rp = verifier.residue_patterns
        self._clean_env(rp)
        text = "Copyright (c) 2026 Example Person\n"
        entry, _patterns = self._exception_fixture(text)
        os.environ[rp.ENV_PATTERNS] = json.dumps([["Example Person", "personal attribution"]])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q", str(root)], check=True, stdin=subprocess.DEVNULL, timeout=30)
            lic = root / "LICENSE"
            lic.write_text(text, encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(root), "add", "LICENSE"], check=True, stdin=subprocess.DEVNULL, timeout=30)
            original = verifier.ALLOWED_RESIDUE_EXCEPTIONS
            try:
                verifier.ALLOWED_RESIDUE_EXCEPTIONS = (entry,)
                report = verifier.verify_residue_and_terminology(root)
                self.assertTrue(report["ok"])
                self.assertEqual(report["allowed_exceptions"], [{"path": "LICENSE", "label": "personal attribution"}])
                # line changed: the finding fails
                lic.write_text("Copyright (c) 2027 Example Person\n", encoding="utf-8", newline="\n")
                with self.assertRaises(ValueError) as caught:
                    verifier.verify_residue_and_terminology(root)
                self.assertIn("LICENSE:1: deployment identifier (personal attribution)", str(caught.exception))
                # the line no longer carries the finding at all: the entry is stale and fails
                lic.write_text("Copyright (c) 2026 Someone Else\n", encoding="utf-8", newline="\n")
                with self.assertRaises(ValueError) as caught:
                    verifier.verify_residue_and_terminology(root)
                self.assertIn("stale allowed exception", str(caught.exception))
                # without the deployment set nothing is applied and nothing is stale
                del os.environ[rp.ENV_PATTERNS]
                report = verifier.verify_residue_and_terminology(root)
                self.assertTrue(report["ok"])
                self.assertEqual(report["allowed_exceptions"], [])
            finally:
                verifier.ALLOWED_RESIDUE_EXCEPTIONS = original

    def test_shipped_exception_entry_is_well_formed(self):
        verifier = load_verifier()
        for entry in verifier.ALLOWED_RESIDUE_EXCEPTIONS:
            self.assertEqual(set(entry), {"path", "label", "line_sha256"})
            self.assertRegex(entry["line_sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual(entry["path"], "LICENSE")

    def test_gate_report_says_whether_the_deployment_set_was_loaded(self):
        """The CLI states the set on stderr in every mode (the CI step's log line), and REQUIRED=1 with an empty set
        (an unset forge secret) fails the run."""
        verifier = load_verifier()
        rp = verifier.residue_patterns
        if (ROOT / rp.LOCAL_PATTERNS_NAME).is_file():
            self.skipTest("a local deployment pattern set is present in this checkout")
        proc = self._run_gate_cli(rp)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["residue"]["deployment_patterns"], rp.NOT_LOADED)
        self.assertIn("WARNING: residue gate passed WITHOUT the deployment pattern set (NOT LOADED", proc.stderr)

        proc = self._run_gate_cli(rp, **{rp.ENV_PATTERNS: json.dumps([[r"\bzz-operator-probe\b", "operator account"]]),
                                         rp.ENV_REQUIRED: "1"})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("residue gate: deployment pattern set loaded (1 patterns, env " + rp.ENV_PATTERNS, proc.stderr)
        self.assertNotIn("WITHOUT", proc.stderr)
        self.assertIn("allowed exception(s)", proc.stderr)

        proc = self._run_gate_cli(rp, **{rp.ENV_PATTERNS: "", rp.ENV_REQUIRED: "1"})
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn(rp.ENV_REQUIRED + "=1 but no deployment pattern set was supplied", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_ci_runs_the_gate_directly_so_its_set_status_reaches_the_log(self):
        workflows = [p for p in (ROOT / ".github" / "workflows" / "ci.yml", ROOT / ".gitea" / "workflows" / "ci.yml") if p.is_file()]
        self.assertTrue(workflows, "no CI workflow file present")
        for wf in workflows:
            with self.subTest(workflow=str(wf.relative_to(ROOT))):
                workflow = wf.read_text(encoding="utf-8")
                self.assertRegex(workflow, r"(?m)^\s+run: \.venv/bin/python scripts/verify_n8_publication_pack\.py\s*$")

    def test_no_tracked_file_carries_a_local_deployment_pattern_set(self):
        verifier = load_verifier()
        name = verifier.residue_patterns.LOCAL_PATTERNS_NAME
        tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files", "--", name], capture_output=True, text=True,
                                 stdin=subprocess.DEVNULL, timeout=30, check=True).stdout.split()
        self.assertEqual(tracked, [])
        self.assertIn(name, (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines())

    def test_every_allowed_private_literal_occurs_in_its_file(self):
        """A value-scoped allowance names only literals its file holds: a stale value (a fixture that was replaced, an
        address that was taken out) would let that address back into the file unnoticed."""
        verifier = load_verifier()
        for rel, values in verifier.RFC1918_FIXTURE_VALUES.items():
            with self.subTest(rel=rel):
                found = set(verifier.IP_PATTERN.findall((ROOT / rel).read_text("utf-8")))
                self.assertEqual(values - found, set())

    def test_public_allowlist_matches_tracked_tree_and_refuses_unclassified_path(self):
        verifier = load_verifier()
        report = verifier.verify_public_allowlist(ROOT)
        self.assertTrue(report["ok"])
        self.assertTrue(report["checked"])
        with tempfile.TemporaryDirectory(prefix="rb-n8-allowlist-") as td:
            tmp = Path(td)
            subprocess.run(["git", "init", "-q", str(tmp)], check=True, stdin=subprocess.DEVNULL, timeout=30)
            (tmp / "AGENTS.md").write_text("private\n", encoding="utf-8")
            (tmp / "README.md").write_text("# Public\n", encoding="utf-8")
            (tmp / "unlisted.py").write_text("x = 1\n", encoding="utf-8")
            (tmp / ".relaybrain-public-allowlist").write_text(
                ".relaybrain-public-allowlist\nREADME.md\n", encoding="utf-8"
            )
            subprocess.run(
                ["git", "-C", str(tmp), "add", ".relaybrain-public-allowlist", "AGENTS.md", "README.md", "unlisted.py"],
                check=True, stdin=subprocess.DEVNULL, timeout=30,
            )
            with self.assertRaisesRegex(ValueError, r"Unclassified path.*unlisted\.py"):
                verifier.verify_public_allowlist(tmp)

    def test_cli_entrypoint_passes_end_to_end(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "verify_n8_publication_pack.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])


if __name__ == "__main__":
    unittest.main()
