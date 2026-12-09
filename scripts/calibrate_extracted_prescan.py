#!/usr/bin/env python3
"""Calibrate the secret pre-scan on EXTRACTED text (document door design 7.5, risk 17).

    docker run --rm --network none --read-only --tmpfs /tmp -e RB_DIGEST_OCR_LANGS=eng+pol \
        --entrypoint python <digest image> - < scripts/calibrate_extracted_prescan.py

`scripts/secret_prescan_calibration.py` calibrated the pre-scan on markdown notes, and its `calibrate_document_prescan`
on hand-written strings that only imitate extracted text. This script runs the real weight-free parsers of the
digester image (pypdfium2, python-docx, Tesseract through `parsers.safe_parse`, the call a digest worker makes) over a
synthetic, public fixture set rendered four ways (a text-layer PDF, a scanned PDF, a DOCX, a PNG), then runs
`digest_prescan.secret_rule` (the rule the ingest worker applies before any derived text is stored, ingest.py) over
each derived text.

- benign: documents a deployment really holds (specs with labelled digests and commit ids, invoices, UUIDs, URLs and
  paths, meeting notes, Polish prose with diacritics). A hit is a false positive: the document would be quarantined.
- secret: the same kind of page with ONE planted credential of a shape the pre-scan targets. A miss is a false
  negative. Every planted value is generated here from a fixed seed; no credential is stored in the tree.

Prints one JSON object with COUNTS and fixture names only, never a derived text or a planted value. Read-only.
"""
import io
import json
import os
import random
import string
import sys
import tempfile
from pathlib import Path

SEED = 20261130
ALNUM = string.ascii_letters + string.digits

BENIGN = {
    "spec-digests": [
        "RelayBrain native store: architecture notes",
        "Section 6.1. The CAS writer stores every object under sha256/<aa>/<bb>/<digest>.",
        "Release digest (sha256): {hex64}",
        "Built from commit {hex40} on the main line.",
        "Image digest sha256:{hex64b} pinned in the compose file.",
    ],
    "invoice": [
        "INVOICE INV-2026-1109     Date 2026-11-09",
        "Customer account 3f9c2a71-8d4e-4b6a-9c05-7e1d2b8a6f40",
        "Item 1  NVMe SSD 2 TB        189.00 EUR",
        "VAT 23%                      43.47 EUR",
        "Total                       232.47 EUR",
    ],
    "runbook": [
        "Operator runbook",
        "1. Run relaybrain-pg-migrate verify.",
        "2. Confirm /livez answers 200 and the lifecycle checkpoint is fresh.",
        "3. Read journalctl -u relaybrain-digest.service for the ready line.",
        "4. Open https://docs.example.org/relaybrain/v1/install?step=4 for the next step.",
    ],
    "minutes-pl": [
        "Protokol ze spotkania, 10 listopada 2026",
        "Zatwierdzono przeglad migracji i harmonogram wydania.",
        "Zespol przygotuje dokumentacje do konca tygodnia.",
        "Nastepne spotkanie: sroda, godzina 14:00.",
        "Uwagi: brak.",
    ],
    "minutes-pl-diacritics": [
        "Notatka służbowa: zakres prac w grudniu",
        "Należy uzupełnić opis wdrożenia i sprawdzić kopię zapasową.",
        "Zażółć gęślą jaźń: test polskich znaków w dokumencie.",
        "Odpowiedzialny: dział infrastruktury, Łódź.",
        "Termin: piątek, 5 grudnia.",
    ],
    "ids-and-paths": [
        "Ticket RB-99481204 closed; see docs/governor.md and src/relaybrain/ingest.py.",
        "Request id 7f3c9a2e-41b8-4d0f-a6e2-93c1d5b7e804 traced in the ledger.",
        "Snapshot pre-release-20261130 kept for seven days.",
        "Card 1b2c3d4e-5f60-4718-a9b0-c1d2e3f40516 in review.",
        "Build 0.1.0b1 wheel installed from the hashed lock.",
    ],
    "receipt-ocr": [
        "RECEIPT #004918   DATE 2026/11/09",
        "ITEM 1   SSD NVME 2TB    189.00",
        "ITEM 2   USB-C CABLE      12.50",
        "VAT 23%                  46.35",
        "TOTAL                   247.85",
    ],
    "letter": [
        "Dear Customer,",
        "Your shipment #RB-99481204 arrived at the Warsaw hub on 2026-11-08 at 14:22 UTC.",
        "Tracking code PL4482019937 is valid for thirty days.",
        "Regards,",
        "Logistics Team",
    ],
}


def secret_pages(rng):
    def tok(n, alphabet=ALNUM):
        while True:
            value = "".join(rng.choice(alphabet) for _ in range(n))
            if any(c.islower() for c in value) and any(c.isupper() for c in value) and any(c.isdigit() for c in value):
                return value

    upper36 = string.ascii_uppercase + string.digits
    head = ["Deployment notes, appendix B", "The following line was pasted from a terminal session:"]
    tail = ["End of appendix."]
    return {
        "bearer-header": head + ["Authorization: Bearer " + tok(40)] + tail,
        "key-assignment": head + ["api_secret = " + tok(40)] + tail,
        "env-line": head + ["SESSION_SECRET=" + tok(44)] + tail,
        "pem-header": head + ["-----BEGIN " + "RSA PRIVATE KEY-----", tok(64), tok(64)] + tail,
        "rh-credential": head + ["rh_" + "live_" + tok(8).lower() + "." + tok(32)] + tail,
        "bare-token": head + ["token " + tok(48)] + tail,
        "aws-style": head + ["AKIA" + "".join(rng.choice(upper36) for _ in range(16))] + tail,
        "github-style": head + ["ghp" + "_" + tok(36)] + tail,
    }


def fill(lines, rng):
    hexd = "0123456789abcdef"
    values = {"hex64": "".join(rng.choice(hexd) for _ in range(64)),
              "hex64b": "".join(rng.choice(hexd) for _ in range(64)),
              "hex40": "".join(rng.choice(hexd) for _ in range(40))}
    return [line.format(**values) for line in lines]


def _pdf_escape(text):
    folded = text.encode("latin-1", "replace").decode("latin-1")
    return folded.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def text_pdf(lines):
    stream = ("BT /F1 11 Tf 50 760 Td " + " ".join(f"({_pdf_escape(ln)}) Tj 0 -16 Td" for ln in lines) + " ET")
    stream = stream.encode("latin-1")
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"]
    out, offsets = bytearray(b"%PDF-1.4\n"), []
    for n, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{n} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def raster(lines, *, width=1700, size=30):
    from PIL import Image, ImageDraw, ImageFont
    font = ImageFont.load_default(size=size)
    page = Image.new("RGB", (width, 120 + len(lines) * int(size * 1.9)), "white")
    draw = ImageDraw.Draw(page)
    for n, line in enumerate(lines):
        draw.text((60, 60 + n * int(size * 1.9)), line, fill="black", font=font)
    return page


def renderings(lines):
    import docx
    out = {"pdf-text": ("application/pdf", text_pdf(lines))}
    buf = io.BytesIO()
    raster(lines).save(buf, format="PDF", resolution=150)
    out["pdf-scanned"] = ("application/pdf", buf.getvalue())
    document = docx.Document()
    for line in lines:
        document.add_paragraph(line)
    buf = io.BytesIO()
    document.save(buf)
    out["docx"] = ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", buf.getvalue())
    buf = io.BytesIO()
    raster(lines).save(buf, format="PNG")
    out["png"] = ("image/png", buf.getvalue())
    return out


def extract(tmp, name, media_type, data):
    from relaybrain import parsers
    path = Path(tmp) / name
    path.write_bytes(data)
    fd = os.open(path, os.O_RDONLY)
    try:
        result = parsers.safe_parse(fd, media_type, ocr=True)
    finally:
        os.close(fd)
    if isinstance(result, parsers.Derived):
        return result.text, result.enriched_by
    return None, getattr(result, "reason", type(result).__name__)


def _xlsx_bytes(lines):
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Sheet1"
    for row_idx, line in enumerate(lines, start=1):
        ws.cell(row=row_idx, column=1, value=line)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _csv_bytes(lines):
    import csv as _csv
    buf = io.StringIO()
    w = _csv.writer(buf, lineterminator="\n")
    w.writerow(["section", "text"])
    for idx, line in enumerate(lines, start=1):
        w.writerow([f"row-{idx}", line])
    return buf.getvalue().encode("utf-8")


def _code_fixtures(rng):
    def tok(n):
        while True:
            v = "".join(rng.choice(ALNUM) for _ in range(n))
            if any(c.islower() for c in v) and any(c.isupper() for c in v) and any(c.isdigit() for c in v):
                return v

    benign = {
        "py-service": ("text/x-python", b"def clamp_bytes(val: int, floor: int = 1024) -> int:\n    return max(val, floor)\n"),
        "ts-types": ("text/typescript", b"export interface UploadReceipt {\n  readonly ref: string;\n  readonly digestionState: string;\n}\n"),
        "js-helper": ("text/javascript", b"export function shortHash(hex) { return String(hex || '').slice(0, 12); }\n"),
        "sh-script": ("application/x-sh", b"#!/usr/bin/env bash\nset -euo pipefail\necho 'digester ready'\n"),
        "ps1-script": ("application/x-powershell", b"$ErrorActionPreference = 'Stop'\nWrite-Output 'Checking status'\n"),
        "sql-query": ("application/sql", b"SELECT ref, media_type, digestion_state FROM rb_documents.documents WHERE NOT erased;\n"),
        "json-cfg": ("application/json", b'{"embeddings": {"mode": "text", "dimensions": 768}, "ocr": true}\n'),
        "yaml-cfg": ("application/yaml", b"ocr:\n  enabled: true\n  languages: eng+pol\n"),
    }
    secrets = {
        "py-bearer": ("text/x-python", f'HEADERS = {{"Authorization": "Bearer {tok(40)}"}}\n'.encode("utf-8")),
        "ts-rh-cred": ("text/typescript", f'const TOKEN = "rh_live_abcd1234.{tok(24)}";\n'.encode("utf-8")),
        "sh-env-secret": ("application/x-sh", f'export API_SECRET={tok(40)}\n'.encode("utf-8")),
        "json-key": ("application/json", f'{{"api_secret": "{tok(40)}"}}\n'.encode("utf-8")),
    }
    return benign, secrets


def calibrate_b4(repo_scan_dirs=()):
    """Calibrate digest_prescan.secret_rule on CSV, XLSX (real openpyxl parse), and code fixtures."""
    from relaybrain import digest_prescan, parsers
    rng = random.Random(SEED + 4)
    out = {"seed": SEED + 4, "rule": "digest_prescan.secret_rule", "classes": {}, "parsers": {}}
    with tempfile.TemporaryDirectory() as tmp:
        # CSV & XLSX from filled BENIGN and secret_pages
        benign_corpus = {k: fill(v, rng) for k, v in BENIGN.items()}
        secret_corpus = secret_pages(rng)
        for cls_name, mt, builder in (
            ("csv", "text/csv", _csv_bytes),
            ("xlsx", parsers.XLSX_MEDIA_TYPE, _xlsx_bytes),
        ):
            row = {"benign": 0, "false_positives": [], "secret": 0, "misses": [], "not_extracted": []}
            for kind, corpus in (("benign", benign_corpus), ("secret", secret_corpus)):
                for name, lines in corpus.items():
                    text, how = extract(tmp, f"b4-{kind}-{name}.{cls_name}", mt, builder(lines))
                    if text is None:
                        row["not_extracted"].append(f"{kind}:{name}:{how}")
                        continue
                    out["parsers"].setdefault(cls_name, set()).add(how.split("@")[0])
                    hit = digest_prescan.secret_rule(text)
                    row[kind] += 1
                    if kind == "benign" and hit is not None:
                        row["false_positives"].append(f"{name}:{hit}")
                    if kind == "secret" and hit is None:
                        row["misses"].append(name)
            row["false_positive_rate"] = round(len(row["false_positives"]) / row["benign"], 4) if row["benign"] else None
            row["recall"] = round(1 - len(row["misses"]) / row["secret"], 4) if row["secret"] else None
            out["classes"][cls_name] = row

        # Code fixtures
        code_benign, code_secret = _code_fixtures(rng)
        crow = {"benign": 0, "false_positives": [], "secret": 0, "misses": [], "not_extracted": []}
        for kind, cmap in (("benign", code_benign), ("secret", code_secret)):
            for name, (mt, payload) in cmap.items():
                text, how = extract(tmp, f"b4-{kind}-{name}", mt, payload)
                if text is None:
                    crow["not_extracted"].append(f"{kind}:{name}:{how}")
                    continue
                out["parsers"].setdefault("code", set()).add(how.split("@")[0])
                hit = digest_prescan.secret_rule(text)
                crow[kind] += 1
                if kind == "benign" and hit is not None:
                    crow["false_positives"].append(f"{name}:{hit}")
                if kind == "secret" and hit is None:
                    crow["misses"].append(name)
        crow["false_positive_rate"] = round(len(crow["false_positives"]) / crow["benign"], 4) if crow["benign"] else None
        crow["recall"] = round(1 - len(crow["misses"]) / crow["secret"], 4) if crow["secret"] else None
        out["classes"]["code"] = crow

    if repo_scan_dirs:
        total = 0
        refused = 0
        by_rule = {}
        for root_dir in repo_scan_dirs:
            for p in sorted(Path(root_dir).rglob("*")):
                if p.is_file() and p.suffix.lower() in (".py", ".ts", ".tsx", ".js", ".sh", ".ps1", ".sql", ".json", ".yaml", ".yml", ".csv"):
                    txt = p.read_text("utf-8", errors="replace")
                    total += 1
                    rule = digest_prescan.secret_rule(txt)
                    if rule is not None:
                        refused += 1
                        by_rule[rule] = by_rule.get(rule, 0) + 1
        out["repo_code_scan"] = {
            "files": total,
            "refused": refused,
            "refusal_rate": round(refused / max(1, total), 4),
            "by_rule": by_rule,
        }
    out["parsers"] = {k: sorted(v) for k, v in out["parsers"].items()}
    return out


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Calibrate extracted pre-scan")
    ap.add_argument("--b4", action="store_true", help="Run CSV, XLSX, and code calibration (ATT-B4)")
    ap.add_argument("--scan-dir", action="append", default=[], help="Optional repo code directories to scan counts-only")
    args = ap.parse_args(argv)
    if args.b4:
        print(json.dumps(calibrate_b4(args.scan_dir), indent=1, sort_keys=True))
        return 0
    from relaybrain import digest_prescan, parsers
    rng = random.Random(SEED)
    classes = ("pdf-text", "pdf-scanned", "docx", "png")
    report = {"seed": SEED, "ocr_languages": parsers.ocr_languages(), "rule": "digest_prescan.secret_rule",
              "classes": {c: {"benign": 0, "false_positives": [], "secret": 0, "misses": [], "not_extracted": []}
                          for c in classes},
              "parsers": {}}
    with tempfile.TemporaryDirectory() as tmp:
        for kind, corpus in (("benign", {k: fill(v, rng) for k, v in BENIGN.items()}), ("secret", secret_pages(rng))):
            for name, lines in corpus.items():
                for cls, (media_type, data) in renderings(lines).items():
                    text, how = extract(tmp, f"{kind}-{name}-{cls}", media_type, data)
                    row = report["classes"][cls]
                    if text is None:
                        row["not_extracted"].append(f"{kind}:{name}:{how}")
                        continue
                    report["parsers"].setdefault(cls, set()).add(how.split("@")[0] + ("+tesseract" if "tesseract" in how else ""))
                    hit = digest_prescan.secret_rule(text)
                    row[kind] += 1
                    if kind == "benign" and hit is not None:
                        row["false_positives"].append(f"{name}:{hit}")
                    if kind == "secret" and hit is None:
                        row["misses"].append(name)
    for cls, row in report["classes"].items():
        row["false_positive_rate"] = round(len(row["false_positives"]) / row["benign"], 4) if row["benign"] else None
        row["recall"] = round(1 - len(row["misses"]) / row["secret"], 4) if row["secret"] else None
    report["parsers"] = {k: sorted(v) for k, v in report["parsers"].items()}
    print(json.dumps(report, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
