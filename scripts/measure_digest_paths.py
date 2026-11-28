#!/usr/bin/env python3
"""Measure the digester's weight-free path inside the digester image (document door design 7.1, risk 1).

    docker run --rm --network none --read-only --tmpfs /tmp --entrypoint python <image> - < scripts/measure_digest_paths.py

Generates a synthetic, public fixture set (text-layer PDFs of 2 and 50 pages, a scanned one-page PDF, a DOCX with
paragraphs and a table, a PNG with printed text, a two-frame GIF), then for each runs the probe and the full digest
in a FRESH Python process (as a worker does) and records wall time, CPU time and peak RSS of that process. Prints one
JSON object. The Docling path is not measured: Docling and its weights are not in the image's lock.
"""
import io
import json
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RUNS = 3
CHILD = r"""
import json, os, resource, sys
from relaybrain import parsers
op, media_type, path = sys.argv[1:4]
fd = os.open(path, os.O_RDONLY)
if op == "probe":
    r = parsers.probe_document(fd, media_type)
    out = {"status": r.status, "code": r.code, "pages": r.pages}
else:
    r = parsers.safe_parse(fd, media_type, ocr=True)
    out = {"type": type(r).__name__, "enriched_by": getattr(r, "enriched_by", None),
           "reason": getattr(r, "reason", None), "chars": len(getattr(r, "text", "") or "")}
out["rss_worker_mib"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
out["rss_tesseract_mib"] = round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024, 1)
print(json.dumps(out))
"""


def pdf_text(pages):
    objs, kids = [], []
    objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objs.append(None)
    font = 3 + 2 * pages
    for i in range(pages):
        kids.append(f"{3 + 2 * i} 0 R")
        lines = " ".join(f"(Line {n} of page {i + 1}: public fixture text for measuring the parser.) Tj 0 -14 Td"
                         for n in range(40))
        stream = ("BT /F1 10 Tf 50 760 Td " + lines + " ET").encode()
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {4 + 2 * i} 0 R "
                    f"/Resources << /Font << /F1 {font} 0 R >> >> >>".encode())
        objs.append(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
    objs[1] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {pages} >>".encode()
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    out, offsets = bytearray(b"%PDF-1.4\n"), []
    for n, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{n} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def fixtures(tmp):
    from PIL import Image, ImageDraw, ImageFont
    import docx
    out = {}
    out["pdf-2p"] = ("application/pdf", pdf_text(2))
    out["pdf-50p"] = ("application/pdf", pdf_text(50))
    page = Image.new("RGB", (1240, 1754), "white")
    draw = ImageDraw.Draw(page)
    font = ImageFont.load_default(size=36)
    for n in range(20):
        draw.text((80, 80 + n * 70), f"Scanned line {n}: public fixture text.", fill="black", font=font)
    buf = io.BytesIO()
    page.save(buf, format="PDF", resolution=150)
    out["pdf-scanned-1p"] = ("application/pdf", buf.getvalue())
    document = docx.Document()
    for n in range(200):
        document.add_paragraph(f"Paragraph {n}: public fixture text for measuring the DOCX path.")
    table = document.add_table(rows=20, cols=4)
    for r, row in enumerate(table.rows):
        for c, cell in enumerate(row.cells):
            cell.text = f"r{r}c{c}"
    buf = io.BytesIO()
    document.save(buf)
    out["docx-200par-table"] = ("application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                                buf.getvalue())
    image = Image.new("RGB", (1400, 220), "white")
    ImageDraw.Draw(image).text((40, 60), "PUBLIC FIXTURE OCR TEXT", fill="black", font=ImageFont.load_default(size=72))
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    out["png-ocr"] = ("image/png", buf.getvalue())
    frames = [image, Image.new("RGB", (1400, 220), "black")]
    buf = io.BytesIO()
    frames[0].save(buf, format="GIF", save_all=True, append_images=frames[1:])
    out["gif-2frames"] = ("image/gif", buf.getvalue())
    paths = {}
    for name, (mt, data) in out.items():
        path = Path(tmp) / name
        path.write_bytes(data)
        paths[name] = (mt, str(path), len(data))
    return paths


def measure(op, media_type, path):
    best = None
    for _ in range(RUNS):
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        started = time.monotonic()
        proc = subprocess.run([sys.executable, "-I", "-c", CHILD, op, media_type, path], capture_output=True,
                              text=True, timeout=600)
        wall = time.monotonic() - started
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        cpu = (after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime)
        sample = {"wall_s": round(wall, 3), "cpu_s": round(cpu, 3),
                  "result": json.loads(proc.stdout) if proc.stdout else proc.stderr[-300:]}
        if best is None or sample["wall_s"] < best["wall_s"]:
            best = sample
    return best


def main():
    with tempfile.TemporaryDirectory() as tmp:
        results = {}
        for name, (mt, path, size) in fixtures(tmp).items():
            results[name] = {"bytes": size, "probe": measure("probe", mt, path), "digest": measure("digest", mt, path)}
    print(json.dumps({"runs_per_cell": RUNS, "statistic": "fastest of runs; RSS is the worker process's own peak and its Tesseract child's",
                      "python": sys.version.split()[0], "results": results}, indent=1))


if __name__ == "__main__":
    main()
