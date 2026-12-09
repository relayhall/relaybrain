"""Caller side of the digester fixture run (tests/test_digest_polish_ocr_live.py). Runs in its OWN container as the
service uid, with the committed fixtures mounted read-only at /fixtures and the digester's socket volume; digests
each fixture through the real supervisor and its sandboxed workers and prints one JSON object (fixture name ->
status, reason, enriched_by, text)."""
import json
import os
import time

from relaybrain import digester

# RB_DIGEST_SOCKET / RB_FIXTURE_DIR / RB_DIGEST_SUPERVISOR_UID let the same caller run as a read-back on an
# installed digester (deployment/digester/UNIT-PLAN.md); the defaults are the fixture run's container paths.
SOCKET = os.environ.get("RB_DIGEST_SOCKET", "/run/relaybrain-digest/digest.sock")
FIXTURES = os.environ.get("RB_FIXTURE_DIR", "/fixtures")
SUPERVISOR_UID = int(os.environ.get("RB_DIGEST_SUPERVISOR_UID", "0"))
CASES = [
    ("text-layer.pdf", "application/pdf"),
    ("polish.docx", digester.parsers.DOCX_MEDIA_TYPE),
    ("english.png", "image/png"),
    ("polish-scan.png", "image/png"),
    ("polish-scan.pdf", "application/pdf"),
]

POLISH = ("Zażółć", "gęślą", "jaźń", "Pchnąć", "łódź", "jeża", "ośm", "skrzyń")
# What each fixture must give back. The verdict is the read-back's pass or fail: exit 1 on any failure.
EXPECT = {
    "text-layer.pdf": ("RelayBrain digester text layer fixture",),
    "polish.docx": POLISH,
    "english.png": ("Quarterly", "digest", "fixture", "image", "text"),
    "polish-scan.png": POLISH,
    "polish-scan.pdf": POLISH,
}


def main() -> None:
    deadline = time.monotonic() + 60
    while not os.path.exists(SOCKET) and time.monotonic() < deadline:
        time.sleep(0.5)
    client = digester.DigesterClient(SOCKET, expected_supervisor_uid=SUPERVISOR_UID)
    out: dict = {"status_start": client.status()}
    for name, media_type in CASES:
        try:
            res = client.digest_path(os.path.join(FIXTURES, name), media_type)
            out[name] = {"type": type(res).__name__, **res.__dict__}
        except Exception as exc:  # noqa: BLE001
            out[name] = {"type": "error", "error": repr(exc)[:300]}
    out["status_end"] = client.status()
    failures = [name for name, words in EXPECT.items()
                if out[name].get("type") != "Derived" or any(w not in out[name].get("text", "") for w in words)]
    if out["status_end"].get("retired"):
        failures.append("retired slots")
    out["verdict"] = {"ok": not failures, "failures": failures}
    print(json.dumps(out, ensure_ascii=False))
    raise SystemExit(0 if not failures else 1)


if __name__ == "__main__":
    main()
