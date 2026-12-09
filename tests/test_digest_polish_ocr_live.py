"""The shipped digester image reads a text PDF, a DOCX, an image and a scanned Polish page, for real.

Needs Docker with compose and the image built from Dockerfile.digest:

    RB_TEST_DIGEST_IMAGE=<image tag> python -m unittest tests.test_digest_polish_ocr_live

The digester container is started from the SHIPPED overlay (deployment/digest/compose.digest.overlay.yml) with the
shipped image (tests/support/compose.digest-fixtures.yml); a caller in its own container digests the committed
fixtures (tests/fixtures/digest/, made by tests/support/make_digest_fixtures.py) through the supervisor and its
sandboxed workers. The Polish words must come back with their diacritics: the image carries the pol pack and
RB_DIGEST_OCR_LANGS=eng+pol. RB_TEST_DIGEST_PROJECT names the compose project (default: LANE_NAME_PREFIX +
-dd3fixtures, else rbfixtures).
"""
import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = os.environ.get("RB_TEST_DIGEST_IMAGE", "")
PROJECT = os.environ.get("RB_TEST_DIGEST_PROJECT") or (
    os.environ["LANE_NAME_PREFIX"] + "-dd3fixtures" if os.environ.get("LANE_NAME_PREFIX") else "rbfixtures")
OVERLAY = ROOT / "deployment" / "digest" / "compose.digest.overlay.yml"
FIXTURE_RUN = ROOT / "tests" / "support" / "compose.digest-fixtures.yml"
POLISH_WORDS = ("Zażółć", "gęślą", "jaźń", "Pchnąć", "łódź", "jeża", "ośm", "skrzyń")


def _compose(*args, check=True, timeout=600):
    env = {**os.environ, "RB_FIXTURE_IMAGE": IMAGE, "RELAYBRAIN_PUID": "64000", "RELAYBRAIN_CAS_OWNER_UID": "64000"}
    return subprocess.run(["docker", "compose", "-p", PROJECT, "-f", str(OVERLAY), "-f", str(FIXTURE_RUN), *args],
                          env=env, check=check, capture_output=True, text=True, timeout=timeout,
                          stdin=subprocess.DEVNULL)


@unittest.skipUnless(IMAGE, "needs Docker compose and the digest image (set RB_TEST_DIGEST_IMAGE)")
class DigestFixturesLive(unittest.TestCase):
    r: dict = {}

    @classmethod
    def setUpClass(cls):
        _compose("--profile", "fixtures", "down", "-v", "--remove-orphans", check=False)
        try:
            _compose("up", "-d", "--no-build", "relaybrain-digest")
            # the caller exits 1 when its own verdict fails; the tests below say which fixture
            out = _compose("--profile", "fixtures", "run", "--rm", "-T", "fixture-caller", check=False, timeout=900)
            cls.r = json.loads([ln for ln in out.stdout.splitlines() if ln.startswith("{")][-1])
        except Exception as exc:
            logs = _compose("logs", "--no-color", "relaybrain-digest", check=False)
            cls.setup_error = f"{exc!r} {getattr(exc, 'stderr', '')}\n{logs.stdout[-4000:]}"
            cls.r = {}
        finally:
            _compose("--profile", "fixtures", "down", "-v", "--remove-orphans", check=False)

    def setUp(self):
        if not self.r:
            self.fail("fixture run did not happen: " + getattr(self, "setup_error", "no output"))

    def _derived(self, name):
        res = self.r[name]
        self.assertEqual(res["type"], "Derived", res)
        return res

    def test_the_callers_own_verdict_passes(self):
        self.assertEqual(self.r["verdict"], {"ok": True, "failures": []})

    def test_the_supervisor_ran_with_no_retired_slot(self):
        self.assertEqual(self.r["status_start"]["retired"], [])
        self.assertEqual(self.r["status_end"]["retired"], [], self.r["status_end"])

    def test_a_text_layer_pdf_needs_no_ocr(self):
        res = self._derived("text-layer.pdf")
        self.assertIn("RelayBrain digester text layer fixture", res["text"])
        self.assertNotIn("tesseract", res["enriched_by"])

    def test_a_docx_keeps_its_polish_diacritics(self):
        res = self._derived("polish.docx")
        for word in POLISH_WORDS:
            self.assertIn(word, res["text"])

    def test_an_english_image_is_read(self):
        res = self._derived("english.png")
        self.assertIn("tesseract", res["enriched_by"])
        self.assertIn("Quarterly digest fixture image text", " ".join(res["text"].split()))

    def test_a_scanned_polish_page_comes_back_with_its_diacritics(self):
        for name in ("polish-scan.png", "polish-scan.pdf"):
            with self.subTest(fixture=name):
                res = self._derived(name)
                self.assertIn("tesseract", res["enriched_by"])
                for word in POLISH_WORDS:
                    self.assertIn(word, res["text"], res["text"])


if __name__ == "__main__":
    unittest.main()
