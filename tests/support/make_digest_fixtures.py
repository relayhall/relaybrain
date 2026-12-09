#!/usr/bin/env python3
"""Regenerate the digester's committed document fixtures (tests/fixtures/digest/).

    python make_digest_fixtures.py --font <a TrueType font with Polish glyphs, e.g. DejaVuSans.ttf> --out <dir>

Needs pillow and python-docx (both in the digester image). Every text is synthetic and public. The fixtures:
- text-layer.pdf: one page with an English text layer (no OCR needed);
- polish.docx: Polish prose with diacritics in a DOCX body paragraph;
- english.png: English text rendered as an image (OCR, eng);
- polish-scan.png and polish-scan.pdf: Polish prose with diacritics rendered as an image, the PDF with no text layer
  (a scanned page: OCR, pol).
tests/test_digest_polish_ocr_live.py digests them through the shipped image and checks the words below come back.
"""
import argparse
import io
from pathlib import Path

TEXT_LAYER = "RelayBrain digester text layer fixture"
ENGLISH_IMAGE = "Quarterly digest fixture image text"
POLISH_LINES = ["Zażółć gęślą jaźń.", "Pchnąć w tę łódź jeża", "lub ośm skrzyń fig."]


def text_layer_pdf(text: str) -> bytes:
    stream = f"BT /F1 18 Tf 50 720 Td ({text}) Tj ET".encode("ascii")
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, offsets = bytearray(b"%PDF-1.4\n"), []
    for n, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{n} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def render(lines: list[str], font_path: str):
    from PIL import Image, ImageDraw, ImageFont

    font = ImageFont.truetype(font_path, 56)
    image = Image.new("L", (1500, 110 + 90 * len(lines)), 255)
    draw = ImageDraw.Draw(image)
    for i, line in enumerate(lines):
        draw.text((60, 50 + 90 * i), line, fill=0, font=font)
    return image


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--font", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "text-layer.pdf").write_bytes(text_layer_pdf(TEXT_LAYER))

    from docx import Document

    doc = Document()
    doc.core_properties.author = "fixture"
    doc.add_paragraph(" ".join(POLISH_LINES))
    buf = io.BytesIO()
    doc.save(buf)
    (out / "polish.docx").write_bytes(buf.getvalue())

    render([ENGLISH_IMAGE], a.font).save(out / "english.png", format="PNG", optimize=True)
    scan = render(POLISH_LINES, a.font)
    scan.save(out / "polish-scan.png", format="PNG", optimize=True)
    scan.convert("RGB").save(out / "polish-scan.pdf", format="PDF", resolution=150.0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
