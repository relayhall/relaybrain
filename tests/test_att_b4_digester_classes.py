"""Slice ATT-B4 unit and integration tests (§6): text-like types (UTF-8 & UTF-16, CSV row cap),
XLSX values-only (formulas never evaluated), PPTX slides + notes, TIFF OCR, magic-byte refuse list
(executables, installers, disk images, macro-enabled Office, zip bombs), stored-only with reason,
archives never opened with preview notice, and full-text secret pre-scan refusal at preview."""
from __future__ import annotations

import io
import os
import shutil
import struct
import unittest
import zipfile
from unittest.mock import patch

import importlib.util
from relaybrain import parsers

_HAS_GOV = importlib.util.find_spec("starlette") is not None and importlib.util.find_spec("jwt") is not None
if _HAS_GOV:
    import time
    import uuid
    import jwt
    from starlette.testclient import TestClient
    from relaybrain import http, ingest
    from support import governor_fixture as gf
    import hashlib
    import pathlib
    import tempfile
    from test_dd2_governor_documents import FakePgDocumentStore, _b64json
    from test_dd4_post_commit_digestion import SqlEmulatedConnection, StubDigesterClient
    _GOV_WORLD_BASE = gf.GovernorWorld
else:
    _GOV_WORLD_BASE = type("_DummyBase", (), {})


def _has(module: str) -> bool:
    try:
        __import__(module)
        return True
    except ImportError:
        return False


REQUIRE = os.environ.get("RB_TEST_DIGEST_REQUIRE_LIBS") == "1"
HAS_OPENPYXL = _has("openpyxl")
HAS_PPTX = _has("pptx")
HAS_PIL = _has("PIL")


def needs(flag: bool, what: str):
    if REQUIRE:
        return lambda fn: fn
    return unittest.skipUnless(flag, what + " is in the digester lock only")


def _make_xlsx(rows, *, formula_only_cell=None, active_macro=False) -> bytes:
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Budget"
    for r_i, row in enumerate(rows, start=1):
        for c_i, val in enumerate(row, start=1):
            ws.cell(row=r_i, column=c_i, value=val)
    if formula_only_cell is not None:
        r_i, c_i, expr = formula_only_cell
        ws.cell(row=r_i, column=c_i, value=expr)
    buf = io.BytesIO()
    wb.save(buf)
    raw = buf.getvalue()
    if active_macro:
        patched = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(patched, "w") as zout:
            for item in zin.infolist():
                zout.writestr(item, zin.read(item.filename))
            zout.writestr("xl/vbaProject.bin", b"VBA")
        return patched.getvalue()
    return raw


def _make_pptx(slides_spec, *, with_activex=False) -> bytes:
    import pptx
    prs = pptx.Presentation()
    blank = prs.slide_layouts[6]
    for title_txt, body_txt, notes_txt in slides_spec:
        slide = prs.slides.add_slide(blank)
        tb = slide.shapes.add_textbox(pptx.util.Inches(1), pptx.util.Inches(1), pptx.util.Inches(6), pptx.util.Inches(2))
        tb.text_frame.text = f"{title_txt}\n{body_txt}"
        if notes_txt:
            slide.notes_slide.notes_text_frame.text = notes_txt
    buf = io.BytesIO()
    prs.save(buf)
    raw = buf.getvalue()
    if with_activex:
        patched = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(patched, "w") as zout:
            for item in zin.infolist():
                zout.writestr(item, zin.read(item.filename))
            zout.writestr("ppt/activeX/activeX1.xml", b"<ax/>")
        return patched.getvalue()
    return raw


def _make_tiff_bytes(width: int = 8, height: int = 8) -> bytes:
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (width, height), color=(255, 255, 255)).save(buf, format="TIFF")
    return buf.getvalue()


def _make_minimal_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


class TextLikeAndCsvTests(unittest.TestCase):
    def test_text_like_formats_utf8_and_utf16_probe_and_digest(self):
        samples = [
            ("text/csv", b"col1,col2\nalpha,10\nbeta,20\n", "alpha,10"),
            ("text/tab-separated-values", b"col1\tcol2\nalpha\t10\n", "alpha\t10"),
            ("application/json", b'{"service": "relaybrain", "ready": true}\n', '"relaybrain"'),
            ("application/yaml", b"mode: text\nocr: true\n", "mode: text"),
            ("application/xml", b"<config><mode>text</mode></config>\n", "<config>"),
            ("text/x-log", b"2026-12-02T07:00:00Z INFO digester started\n", "digester started"),
            ("text/x-python", b"def hello():\n    return 'world'\n", "def hello"),
            ("text/x-php", b"<?php echo 'ok'; ?>\n", "echo"),
            ("text/javascript", b"export const x = 42;\n", "export const x"),
            ("text/typescript", b"export const y: number = 42;\n", "y: number"),
            ("application/x-sh", b"#!/bin/sh\necho ok\n", "echo ok"),
            ("application/x-powershell", b"Write-Output 'ok'\n", "Write-Output"),
            ("application/sql", b"SELECT 1;\n", "SELECT 1"),
        ]
        for mt, payload, needle in samples:
            with self.subTest(mt=mt):
                pr = parsers.probe_document(payload, mt)
                self.assertEqual(pr.status, "ok", pr)
                self.assertIn(needle, pr.sample)
                dr = parsers.safe_parse(payload, mt)
                self.assertIsInstance(dr, parsers.Derived)
                self.assertIn(needle, dr.text)

        # UTF-16 LE BOM, BE BOM, and BOM-less Polish + ASCII text
        text_pl = "Protokół spotkania 2026\nWartość: 123.45\n"
        for enc, payload in (
            ("utf-16-le-bom", text_pl.encode("utf-16")),
            ("utf-16-be-bom", b"\xfe\xff" + text_pl.encode("utf-16-be")),
            ("utf-16-le-raw", "col1,col2\nval1,val2\n".encode("utf-16-le")),
        ):
            with self.subTest(enc=enc):
                pr = parsers.probe_document(payload, "text/plain")
                self.assertEqual(pr.status, "ok", pr)
                dr = parsers.safe_parse(payload, "text/plain")
                self.assertIsInstance(dr, parsers.Derived)
                self.assertIn("2026" if enc != "utf-16-le-raw" else "val1", dr.text)

        # Random binary / invalid utf-16 mojibake still refused as media_mismatch
        for bad in (b"\xff\xfe\xfd invalid utf8", b"hello\x00\x01\x02\x03"):
            pr = parsers.probe_document(bad, "text/plain")
            self.assertEqual((pr.status, pr.code), ("refused", "media_mismatch"))

    def test_csv_row_cap_truncates_output_while_prescan_checks_all_rows(self):
        rows = [f"item_{i},clean_{i}" for i in range(60)]
        csv_bytes = ("id,label\n" + "\n".join(rows)).encode("utf-8")
        with patch.object(parsers, "CSV_MAX_ROWS", 25):
            pr = parsers.probe_document(csv_bytes, "text/csv")
            self.assertEqual(pr.status, "ok")
            dr = parsers.safe_parse(csv_bytes, "text/csv")
            self.assertIsInstance(dr, parsers.Derived)
            self.assertTrue(dr.truncated)
            self.assertEqual(len(dr.text.splitlines()), 25)

            # A secret BEYOND the row cap (row 40 > 25) MUST still refuse at preview (nothing stored!)
            secret_rows = [f"item_{i},clean_{i}" for i in range(45)]
            secret_rows[40] = "item_40,Bearer aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hJ3lN6qS9u"
            secret_csv = ("id,label\n" + "\n".join(secret_rows)).encode("utf-8")
            pr_sec = parsers.probe_document(secret_csv, "text/csv")
            self.assertEqual((pr_sec.status, pr_sec.code), ("refused", "content_secret_suspect"))


class XlsxPptxTiffTests(unittest.TestCase):
    @needs(HAS_OPENPYXL, "openpyxl")
    def test_xlsx_values_only_formulas_never_evaluated_and_wrong_ooxml_rejected(self):
        # Formula without cached value emits empty/no computed 2+2=4; literal values emit Sheet!A1: val
        xlsx = _make_xlsx([["Account", "Total"], ["Infra", 1234]], formula_only_cell=(2, 3, "=1+2+3+4"))
        pr = parsers.probe_document(xlsx, parsers.XLSX_MEDIA_TYPE)
        self.assertEqual(pr.status, "ok", pr)
        self.assertEqual(pr.digestion, "text-layer")
        self.assertIn("Budget!A1: Account", pr.sample)
        dr = parsers.safe_parse(xlsx, parsers.XLSX_MEDIA_TYPE)
        self.assertIsInstance(dr, parsers.Derived)
        self.assertIn("Budget!B2: 1234", dr.text)
        # Verify openpyxl never emits or evaluates unevaluated formula strings (=1+2+3+4) under data_only=True
        self.assertNotIn("=1+2+3+4", dr.text)
        self.assertNotIn("Budget!C2: 10", dr.text)

        # Cell cap truncation
        with patch.object(parsers, "XLSX_MAX_CELLS", 2):
            dr_cap = parsers.safe_parse(xlsx, parsers.XLSX_MEDIA_TYPE)
            self.assertIsInstance(dr_cap, parsers.Derived)
            self.assertTrue(dr_cap.truncated)
            self.assertEqual(len(dr_cap.text.splitlines()), 2)

        # Macro-enabled XLSX (vbaProject.bin) refused as active_content
        xlsm = _make_xlsx([["A", "B"]], active_macro=True)
        pr_mac = parsers.probe_document(xlsm, parsers.XLSX_MEDIA_TYPE)
        self.assertEqual((pr_mac.status, pr_mac.code), ("refused", "active_content"))
        self.assertEqual(parsers.safe_parse(xlsm, parsers.XLSX_MEDIA_TYPE), parsers.Absent("active-content"))

        # XLSX submitted as DOCX is refused as media_mismatch
        pr_swap = parsers.probe_document(xlsx, parsers.DOCX_MEDIA_TYPE)
        self.assertEqual((pr_swap.status, pr_swap.code), ("refused", "media_mismatch"))

    @needs(HAS_PPTX, "python-pptx")
    def test_pptx_slides_and_speaker_notes_extracted_and_activex_refused(self):
        pptx_bytes = _make_pptx([
            ("Quarterly Plan", "Ship digester classes", "Remind team about security gates"),
            ("Second Slide", "Values only in spreadsheets", None),
        ])
        pr = parsers.probe_document(pptx_bytes, parsers.PPTX_MEDIA_TYPE)
        self.assertEqual(pr.status, "ok", pr)
        self.assertEqual(pr.pages, 2)
        self.assertIn("Quarterly Plan", pr.sample)
        dr = parsers.safe_parse(pptx_bytes, parsers.PPTX_MEDIA_TYPE)
        self.assertIsInstance(dr, parsers.Derived)
        self.assertEqual(dr.pages, 2)
        self.assertIn("Ship digester classes", dr.text)
        self.assertIn("[notes] Remind team about security gates", dr.text)

        bad_pptx = _make_pptx([("Slide", "Body", None)], with_activex=True)
        self.assertEqual((parsers.probe_document(bad_pptx, parsers.PPTX_MEDIA_TYPE).status,
                          parsers.probe_document(bad_pptx, parsers.PPTX_MEDIA_TYPE).code),
                         ("refused", "active_content"))

    @needs(HAS_PIL, "pillow")
    def test_tiff_probe_dimensions_and_ocr_via_first_frame(self):
        tiff = _make_tiff_bytes(32, 16)
        pr = parsers.probe_document(tiff, "image/tiff")
        self.assertEqual(pr.status, "ok", pr)
        self.assertEqual(pr.dimensions, {"width": 32, "height": 16})
        self.assertEqual(pr.digestion, "ocr")
        dr = parsers.safe_parse(tiff, "image/tiff", ocr=True, ocr_runner=lambda b: "Scanned TIFF invoice")
        self.assertIsInstance(dr, parsers.Derived)
        self.assertEqual(dr.text, "Scanned TIFF invoice")


class RefuseListAndStoredOnlyTests(unittest.TestCase):
    def test_refuse_list_by_magic_bytes_catches_disguised_files(self):
        # PE/MZ executable (with valid PE header offset at 0x3C)
        pe = bytearray(128)
        pe[0:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x40)
        pe[0x40:0x44] = b"PE\x00\x00"

        # MSI installer CFBF with MSI root storage CLSID {000C1084-0000-0000-C000-000000000046}
        msi = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + (b"\x00" * 64) + parsers._MSI_CLSID_LE + b"\x00" * 64

        # DMG trailer ("koly" at EOF-512)
        dmg = (b"\x00" * 1024) + b"koly" + (b"\x00" * 508)

        # ISO 9660 ("CD001" at 0x8001)
        iso = bytearray(0x8010)
        iso[0x8001:0x8006] = b"CD001"

        # VHD ("conectix"), VHDX ("vhdxfile"), QCOW2 ("QFI\xfb"), VMDK ("KDMV")
        vhd = b"conectix" + b"\x00" * 512
        vhdx = b"vhdxfile" + b"\x00" * 512
        qcow2 = b"QFI\xfb" + b"\x00" * 64
        vmdk = b"KDMV" + b"\x00" * 64

        disguised_exec_or_img = [
            ("elf", b"\x7fELF" + b"\x00" * 60),
            ("pe_mz", bytes(pe)),
            ("macho", b"\xcf\xfa\xed\xfe" + b"\x00" * 60),
            ("java_class", b"\xca\xfe\xba\xbe" + b"\x00" * 60),
            ("wasm", b"\x00asm\x01\x00\x00\x00" + b"\x00" * 32),
            ("pkg_xar", b"xar!" + b"\x00" * 60),
            ("msi_disguised_as_doc", msi),
            ("dmg", dmg),
            ("iso", bytes(iso)),
            ("vhd", vhd),
            ("vhdx", vhdx),
            ("qcow2", qcow2),
            ("vmdk", vmdk),
        ]
        for label, payload in disguised_exec_or_img:
            for mt in ("application/octet-stream", "text/plain", "application/msword"):
                with self.subTest(label=label, declared=mt):
                    pr = parsers.probe_document(payload, mt)
                    self.assertEqual(pr.status, "refused", f"{label} as {mt} was not refused: {pr}")
                    self.assertEqual(pr.code, "media_type_unsupported")

        # Macro-enabled Office MIME types & extensions
        plain_zip = _make_minimal_zip({"[Content_Types].xml": b"<Types/>", "xl/workbook.xml": b"<wb/>"})
        pr_xlsm = parsers.probe_document(plain_zip, "application/vnd.ms-excel.sheet.macroEnabled.12")
        self.assertEqual((pr_xlsm.status, pr_xlsm.code), ("refused", "active_content"))
        pr_fname = parsers.probe_document(plain_zip, parsers.XLSX_MEDIA_TYPE, original_filename="report.xlsm")
        self.assertEqual((pr_fname.status, pr_fname.code), ("refused", "active_content"))

    def test_zip_bomb_on_archive_or_ooxml_refused_without_unpacking(self):
        # 4097 entries triggers ZIP_MAX_ENTRIES (4096) via central directory alone
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            for i in range(4097):
                zf.writestr(f"e{i}.txt", b"a")
        bomb_zip = buf.getvalue()
        for mt in ("application/zip", parsers.DOCX_MEDIA_TYPE):
            with self.subTest(mt=mt):
                pr = parsers.probe_document(bomb_zip, mt)
                self.assertEqual((pr.status, pr.code), ("refused", "structure_limit"))

        # High ratio zip bomb (> 100:1)
        big_zeros = b"\x00" * (2 * 1024 * 1024)
        ratio_zip = _make_minimal_zip({"zeros.bin": big_zeros})
        pr_ratio = parsers.probe_document(ratio_zip, "application/zip")
        self.assertEqual((pr_ratio.status, pr_ratio.code), ("refused", "structure_limit"))

    def test_archives_stored_only_never_unpacked_and_legacy_office_admitted(self):
        # Archive intentionally contains a binary named evil.exe with MZ bytes:
        # stored-only archives are NEVER unpacked, so preview passes with "archive: contents not inspected"!
        arc = _make_minimal_zip({"evil.exe": b"MZ" + b"\x00" * 64, "notes.txt": b"Bearer aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hJ3lN6qS9u"})
        pr = parsers.probe_document(arc, "application/zip", original_filename="bundle.zip")
        self.assertEqual(pr.status, "ok", pr)
        self.assertEqual(pr.digestion, "none")
        self.assertEqual(pr.detail, "stored-only:archive")
        self.assertIn("archive: contents not inspected", pr.sample)
        dr = parsers.safe_parse(arc, "application/zip")
        self.assertEqual(dr, parsers.Absent("stored-only", detail="archive"))

        # Legacy Word CFBF (without MSI CLSID) -> stored-only:legacy-office
        legacy_doc = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 120 + b"WordDocument"
        pr_doc = parsers.probe_document(legacy_doc, "application/msword", original_filename="old.doc")
        self.assertEqual(pr_doc.status, "ok", pr_doc)
        self.assertEqual(pr_doc.detail, "stored-only:legacy-office")
        self.assertEqual(parsers.safe_parse(legacy_doc, "application/msword"), parsers.Absent("stored-only", detail="legacy-office"))


@unittest.skipUnless(_HAS_GOV, "governor/ingest integration runs in CI venv")
class GovernorAndIngestB4IntegrationTests(_GOV_WORLD_BASE, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.doc_dir = pathlib.Path(tempfile.mkdtemp(prefix="rb-attb4-unit-"))
        self.cas_root = self.doc_dir / "cas"
        self.cas_root.mkdir(mode=0o700)
        self.staging_dir = self.doc_dir / "staging"
        self.staging_dir.mkdir(mode=0o700)
        store_cids = {("personal", acct): str(uuid.uuid4()) for acct in (gf.A, gf.B, gf.C)}
        for proj in (gf.P, gf.Q, gf.R, gf.S, gf.G):
            store_cids[("project", proj)] = str(uuid.uuid4())
        self.fake_native = FakePgDocumentStore(self.c, self.gov.deployment, self.cas_root, store_cids)
        self.gov.native = self.fake_native
        self.gov.doc_store = self.fake_native
        self.gov.doc_state = self.gov.state
        self.gov.shared_cid = self.fake_native.base_ids["shared"]
        self.gov.public_cid = self.fake_native.base_ids["public"]
        self.gov.configure_documents(
            cas_root=self.cas_root,
            staging_dir=self.staging_dir,
            max_bytes=10 * 1024 * 1024,
            max_open_proposals_per_account=8,
            max_staged_bytes_per_account=128 * 1024 * 1024,
            max_staged_bytes_global=512 * 1024 * 1024,
            daily_bytes=1024 * 1024 * 1024,
            min_free_bytes=2 * 1024 * 1024 * 1024,
        )

    def tearDown(self):
        shutil.rmtree(self.doc_dir, ignore_errors=True)
        super().tearDown()

    def doc_wa(self, op="propose", sub="sub-A", payload=None, dsh=None, dln=None, task=None, **extra):
        changes = {"knd": "document", **extra}
        if op == "propose" and (payload is not None or dsh is not None or dln is not None):
            if payload is not None and dsh is None:
                dsh = hashlib.sha256(payload).hexdigest()
            if payload is not None and dln is None:
                dln = len(payload)
            if dsh is not None:
                changes["dsh"] = dsh
            if dln is not None:
                changes["dln"] = dln
        return self.wa(op, sub=sub, task=task, **changes)

    def put_doc_propose(self, payload: bytes, meta: dict):
        token = self.doc_wa("propose", sub="sub-A", payload=payload)
        with TestClient(http.application(self.s, self.gov)) as client:
            return client.put(
                "/knowledge/write/document/propose",
                content=payload,
                headers={
                    "Authorization": "Bearer " + self.secret,
                    "Content-Type": "application/octet-stream",
                    "X-RH-Write-Assertion": token,
                    "X-RH-Document-Meta": _b64json(meta),
                },
            )
    def test_text_like_secret_refused_at_preview_nothing_stored(self):
        self.gov.digester = None  # text-like preview runs in-process without needing binary digester
        cases = [
            ("text/csv", b"user,auth\nops,Bearer aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hJ3lN6qS9u\n"),
            ("text/x-python", b'SECRET = "rh_live_abcd1234.aB3dE6gH9jK2mN5pQ8sT1vW4yZ"\n'),
            ("text/plain", "API_KEY=aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hJ3lN6qS9u\n".encode("utf-16")),
        ]
        for mt, payload in cases:
            with self.subTest(mt=mt):
                r = self.put_doc_propose(payload, {"media_type": mt})
                self.assertEqual((r.status_code, r.json()["code"]), (403, "content_secret_suspect"))
        self.assertEqual(self.fake_native.document_proposals, {})
        self.assertEqual(list(self.staging_dir.glob("rb-tmp-*")), [])

    def test_archive_propose_commit_ingest_and_utf16_csv_ingest(self):
        def _real_probe_seam(path, mt):
            from relaybrain.governor import Refusal
            res = parsers.probe_document(path, mt)
            if res.status != "ok":
                raise Refusal(res.code or "inspection_failed")
            return {
                "pages": res.pages,
                "dimensions": res.dimensions,
                "sample_unfenced": res.sample,
                "scan": [
                    {
                        "check": ("secret-scan" if item["check"].startswith("secret-scan (") else item["check"]),
                        "result": item["result"],
                    }
                    for item in res.scan
                ],
            }

        self.gov.digester = _real_probe_seam
        arc = _make_minimal_zip({"nested/app.exe": b"MZ\x00\x00"})
        r_prop = self.put_doc_propose(arc, {"media_type": "application/zip", "original_filename": "release.zip"})
        self.assertEqual(r_prop.status_code, 200, r_prop.text)
        prop_json = r_prop.json()
        self.assertIn("archive: contents not inspected", prop_json["preview"].get("sample") or "")

        r_comm = self.call("commit", {
            "protocol_version": 1,
            "assertion": self.doc_wa("commit"),
            "kind": "document",
            "proposal_id": prop_json["proposal_id"],
            "preview_digest": prop_json["preview_digest"],
        })
        doc_ref = r_comm["ref"]
        self.fake_native.documents[doc_ref]["digestion_state"] = "absent:stored-only-archive"
        now = int(time.time())
        read_tok = jwt.encode(
            {"iss": self.g.issuer, "aud": self.g.audience, "sub": "sub-A", "jti": str(uuid.uuid4()),
             "act": "relayhall-core", "grp": [], "iat": now, "nbf": now - 10, "exp": now + 30},
            self.key, algorithm="EdDSA", headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"},
        )
        with TestClient(http.application(self.s, self.gov)) as live_client:
            r_st = live_client.post(
                "/knowledge/document/status",
                json={"protocol_version": 2, "assertion": read_tok, "ref": doc_ref},
                headers={"Authorization": "Bearer " + self.secret},
            )
        self.assertEqual(r_st.status_code, 200, r_st.text)
        self.assertEqual(r_st.json()["digestion_state"], "stored-only:archive")

        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            cas_root = os.path.join(tmp, "cas")
            conn = SqlEmulatedConnection(cas_root)
            ref_zip = conn.seed_document(payload=arc, media_type="application/zip")
            ref_csv16 = conn.seed_document(
                payload="col1,col2\nalpha,beta\n".encode("utf-16"),
                media_type="text/csv",
            )
            client = StubDigesterClient([parsers.Absent("stored-only", detail="archive")])
            worker = ingest.DocumentDigestWorker(
                conn,
                conn.deployment_id,
                cas_root=cas_root,
                digester_client=client,
                free_bytes_fn=lambda _p: 10 * 1024 * 1024 * 1024,
            )
            res1 = worker.cycle()
            self.assertEqual((res1["completed"], res1["failed"]), (2, 0), res1)
            self.assertEqual(conn.documents[ref_zip]["digestion_state"], "absent:stored-only-archive")
            self.assertEqual(conn.documents[ref_csv16]["digestion_state"], "done")
            self.assertEqual(conn.documents[ref_csv16]["derived_ref"], ref_csv16 + ".text")
            self.assertTrue(
                str(conn.documents[ref_csv16]["enriched_by"]).startswith("native-text@1;enc=utf-16"),
                conn.documents[ref_csv16]["enriched_by"],
            )


if __name__ == "__main__":
    unittest.main()
