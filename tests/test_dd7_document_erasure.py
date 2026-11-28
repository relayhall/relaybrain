"""Slice DD-7 pure unit tests: document erasure kind on NM D-4's signed-order machinery,
derived .text head target refusal, live document retirement check, quarantined document R-d
commitment verification, non-disclosing requester receipt wording with backup retention deadline,
and administrator order view for retained shared bytes [7caff884].
"""
from __future__ import annotations

import hashlib
import json
import unittest

from relaybrain.foundation.postgres import erasure
from test_erasure import _Recording, _SignedOrders


class _DocRecording(_Recording):
    """Recording connection double extended with rb_documents.documents state queries."""

    def __init__(
        self,
        *args,
        doc_exists: bool = True,
        doc_tombstoned: bool | None = None,
        doc_erased_after: bool = True,
        filename_after: str | None = None,
        probe_after: dict | None = None,
        page_count_after: int | None = None,
        enriched_by_after: str | None = None,
        byte_length: int = 4096,
        digestion_state: str = "done",
        quarantine_sha256: str | None = None,
        quarantine_length: int | None = None,
        released_sha256: str | None = "e" * 64,
        derived_ref: str | None = None,
        derived_sha256: str | None = None,
        after_changes: dict | None = None,
        retained_cas: int = 0,
        retained_objects: int = 0,
        backup_deadline: str = "2026-11-24T00:00:00+00:00",
        wal_deadline: str | None = None,
        **kwargs,
    ):
        super().__init__(*args, **kwargs)
        self.doc_exists = doc_exists
        self.doc_tombstoned = self.tombstoned if doc_tombstoned is None else doc_tombstoned
        self.doc_erased_after = doc_erased_after
        self.filename_after = filename_after
        self.probe_after = probe_after
        self.page_count_after = page_count_after
        self.enriched_by_after = enriched_by_after
        self.byte_length = byte_length
        self.digestion_state = digestion_state
        self.quarantine_sha256 = quarantine_sha256
        self.quarantine_length = quarantine_length
        self.released_sha256 = released_sha256
        self.derived_ref = derived_ref
        self.derived_sha256 = derived_sha256
        # Columns whose value AFTER the erasure differs from the value before it (DD-7 review N4).
        self.after_changes = dict(after_changes or {})
        self.retained_cas = retained_cas
        self.retained_objects = retained_objects
        self.backup_deadline = backup_deadline
        self.wal_deadline = wal_deadline

    def preserved(self, after: bool) -> tuple:
        values = {
            "byte_length": self.byte_length,
            "released_sha256": self.released_sha256,
            "derived_ref": self.derived_ref,
            "derived_sha256": self.derived_sha256,
            "digestion_state": self.digestion_state,
            "quarantine_sha256": self.quarantine_sha256,
            "quarantine_length": self.quarantine_length,
        }
        if after:
            values.update(self.after_changes)
        return tuple(values[column] for column in erasure.PRESERVED_DOCUMENT_COMMITMENTS)

    def answer(self, sql, args):
        if sql == getattr(erasure, "DOCUMENT_STATE_BY_REF_SQL", None):
            if not self.doc_exists or args[1] != self.ref:
                return []
            return [(self.doc_tombstoned,) + self.preserved(after=False)]
        if sql == getattr(erasure, "DOCUMENT_COMMITMENTS_SQL", None):
            if not self.doc_exists or args[1] != self.ref:
                return []
            return [
                (
                    self.doc_erased_after,
                    self.doc_tombstoned,
                    self.filename_after,
                    self.probe_after,
                    self.page_count_after,
                    self.enriched_by_after,
                )
                + self.preserved(after=True)
            ]
        if sql == erasure.CLOSE_SQL:
            policy_obj = json.loads(args[2])
            days = policy_obj.get("backup_retention_days", 14)
            wal_days = policy_obj.get("wal_archive_retention_days")
            retained_shared = {}
            if self.retained_objects:
                retained_shared["objects"] = self.retained_objects
            if self.retained_cas:
                retained_shared["cas"] = self.retained_cas
            return [
                (
                    {
                        "version": 1,
                        "deployment": args[0],
                        "request": args[1],
                        "ref": self.ref,
                        "tombstone_version": 2,
                        "opened_at": "2026-11-10T00:00:00+00:00",
                        "opened_by": "relaybrain_erasure",
                        "closed_at": "2026-11-10T00:00:05+00:00",
                        "erased": {step: 1 for step in erasure.DOCUMENTS_STEPS},
                        "retained_shared": retained_shared,
                        "commitments": ["a" * 64],
                        "compaction": {"lsn": "0/1000", "at": "2026-11-10T00:00:04+00:00"},
                        "wal": {
                            "close_lsn": "0/1010",
                            "archive_retention_days": wal_days,
                            "archive_deadline": self.wal_deadline,
                        },
                        "backups": {
                            "retention_days": days,
                            "deadline": self.backup_deadline,
                        },
                        "residuals": ["WAL residual", "backups residual"],
                    },
                )
            ]
        return super().answer(sql, args)


class DD7DocumentErasureUnitTests(_SignedOrders, unittest.TestCase):
    DOC_REF = "doc/" + "d" * 32
    DERIVED_REF = DOC_REF + ".text"

    def setUp(self):
        super().setUp()
        self.doc_sha256 = hashlib.sha256(self.DOC_REF.encode("utf-8")).hexdigest()
        self.derived_sha256 = hashlib.sha256(self.DERIVED_REF.encode("utf-8")).hexdigest()
        self.docs_path = {
            "steps": list(erasure.DOCUMENTS_STEPS),
            "affected_tables": list(erasure.DOCUMENTS_AFFECTED_TABLES),
        }

    def doc_connections(self, **state):
        state.setdefault("ref", self.DOC_REF)
        state.setdefault("reported_path", self.docs_path)
        return (
            _DocRecording(**state),
            _DocRecording(session_user="relaybrain_migration_owner", **state),
        )

    def test_execute_order_erases_retired_document_and_echoes_order_and_residuals(self):
        order = self.parse(self.sign(rsh=self.doc_sha256), ref=self.DOC_REF)
        c, o = self.doc_connections()
        envelope = self.eraser(c, o).execute_order(self.D, order)
        self.assertTrue(envelope["ok"])
        self.assertEqual(c.opened, [(self.D, self.R, self.DOC_REF)])
        self.assertEqual(c.done, list(erasure.DOCUMENTS_STEPS))
        self.assertEqual((envelope["order_kid"], envelope["order_jti"]), ("a", order.jti))
        self.assertIn("governor_proposal_titles", envelope["additional_residuals"])
        self.assertIn("governor_document_proposals", envelope["additional_residuals"])
        canonical = json.dumps(envelope["receipt"], sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertEqual(envelope["receipt_sha256"], hashlib.sha256(canonical).hexdigest())

    def test_execute_order_refuses_derived_text_head_and_live_or_mismatched_document(self):
        # 1. Direct derived .text head target is refused before open()
        derived_order = self.parse(self.sign(rsh=self.derived_sha256))
        c, o = self.doc_connections(ref=self.DERIVED_REF)
        with self.assertRaisesRegex(
            erasure.ErasureRefused,
            r"^erasure targets the original document, never its derived \.text head$",
        ):
            self.eraser(c, o).execute_order(self.D, derived_order)
        self.assertEqual(c.opened, [])

        # 2. Live document (head not tombstoned or rb_documents.documents not tombstoned) is refused before open()
        doc_order = self.parse(self.sign(rsh=self.doc_sha256))
        for state in ({"tombstoned": False}, {"tombstoned": True, "doc_tombstoned": False}):
            c_live, o_live = self.doc_connections(**state)
            with self.subTest(state=state), self.assertRaisesRegex(
                erasure.ErasureRefused,
                "^erasure needs a tombstoned head: retire the live document first$",
            ):
                self.eraser(c_live, o_live).execute_order(self.D, doc_order)
            self.assertEqual(c_live.opened, [])

        # 3. Document head without matching rb_documents.documents row is refused
        c_missing, o_missing = self.doc_connections(doc_exists=False)
        with self.assertRaisesRegex(erasure.ErasureRefused, "^unknown document reference$"):
            self.eraser(c_missing, o_missing).execute_order(self.D, doc_order)
        self.assertEqual(c_missing.opened, [])

        # 4. Live note keeps exact NM D-4 refusal string
        note_order = self.parse(self.sign())
        c_note, o_note = self.connections(tombstoned=False)
        with self.assertRaisesRegex(
            erasure.ErasureRefused,
            "^erasure needs a tombstoned head: retire the live note first$",
        ):
            self.eraser(c_note, o_note).execute_order(self.D, note_order)
        self.assertEqual(c_note.opened, [])

    def test_quarantined_document_erasure_verifies_quarantine_commitments_preserved(self):
        doc_order = self.parse(self.sign(rsh=self.doc_sha256))
        q_sha = "b" * 64
        c_ok, o_ok = self.doc_connections(
            digestion_state="quarantined",
            quarantine_sha256=q_sha,
            quarantine_length=512,
            released_sha256=None,
        )
        env = self.eraser(c_ok, o_ok).execute_order(self.D, doc_order)
        self.assertTrue(env["ok"])
        self.assertEqual(env["document_verification"], {"status": "verified", "basis": "before-erasure", "failures": []})

    def test_a_failed_post_erasure_check_reports_erased_with_a_warning_never_refused(self):
        # DD-7 review N2: the check runs after the erasure closed; a failure is reported in the envelope (the data is
        # gone, the receipt is stored), never raised as a refusal.
        doc_order = self.parse(self.sign(rsh=self.doc_sha256))
        q_sha = "b" * 64
        for bad_state, failure in (
            ({"digestion_state": "quarantined", "quarantine_sha256": None, "quarantine_length": 512},
             "quarantine commitments not preserved"),
            ({"digestion_state": "quarantined", "quarantine_sha256": q_sha, "quarantine_length": None},
             "quarantine commitments not preserved"),
            ({"filename_after": "leaked.pdf"}, "document metadata not cleared"),
            ({"probe_after": {"magic": "ok"}}, "document metadata not cleared"),
            ({"page_count_after": 3}, "document metadata not cleared"),
            ({"enriched_by_after": "worker"}, "document metadata not cleared"),
            ({"doc_erased_after": False}, "document row not marked erased"),
            ({"after_changes": {"byte_length": None}}, "byte_length commitment lost"),
        ):
            c_bad, o_bad = self.doc_connections(**bad_state)
            with self.subTest(bad_state=bad_state):
                env = self.eraser(c_bad, o_bad).execute_order(self.D, doc_order)
                self.assertTrue(env["ok"])
                self.assertEqual(c_bad.done, list(erasure.DOCUMENTS_STEPS))
                self.assertIn(erasure.CLOSE_SQL, [sql for sql, _ in c_bad.log])
                verification = env["document_verification"]
                self.assertEqual((verification["status"], verification["basis"]), ("failed", "before-erasure"))
                self.assertIn(failure, verification["failures"])
                self.assertEqual(erasure.admin_order_view(env)["document_verification"], verification)

    def test_preserved_commitments_are_compared_with_their_pre_erasure_values(self):
        # DD-7 review N4: byte_length, released_sha256, derived_ref, derived_sha256 (and the other preserved columns)
        # must EQUAL the values read before the erasure, not merely be well-formed.
        doc_order = self.parse(self.sign(rsh=self.doc_sha256))
        derived = {"derived_ref": self.DERIVED_REF, "derived_sha256": "c" * 64}
        c_ok, o_ok = self.doc_connections(**derived)
        env = self.eraser(c_ok, o_ok).execute_order(self.D, doc_order)
        self.assertEqual(env["document_verification"], {"status": "verified", "basis": "before-erasure", "failures": []})
        for column, after in (
            ("byte_length", 4097),
            ("byte_length", 0),
            ("released_sha256", "f" * 64),
            ("released_sha256", None),
            ("derived_ref", None),
            ("derived_sha256", "0" * 64),
            ("derived_sha256", None),
            ("digestion_state", "queued"),
            ("quarantine_sha256", "1" * 64),
            ("quarantine_length", 7),
        ):
            c_bad, o_bad = self.doc_connections(after_changes={column: after}, **derived)
            with self.subTest(column=column, after=after):
                env = self.eraser(c_bad, o_bad).execute_order(self.D, doc_order)
                self.assertTrue(env["ok"])
                self.assertEqual(env["document_verification"]["status"], "failed")
                self.assertEqual(env["document_verification"]["failures"], [column + " changed"])
        # The baseline is read before the request is opened, in the owner transaction of the tombstone check.
        c, o = self.doc_connections()
        self.eraser(c, o).execute_order(self.D, doc_order)
        owner_sql = [sql for sql, _ in o.log]
        self.assertLess(owner_sql.index(erasure.DOCUMENT_STATE_BY_REF_SQL), owner_sql.index(erasure.DOCUMENT_COMMITMENTS_SQL))

    def test_resumed_and_replayed_document_orders_are_verified_with_their_basis(self):
        doc_order = self.parse(self.sign(rsh=self.doc_sha256))
        position = erasure.DOCUMENTS_STEPS.index("documents")
        for done, basis in ((erasure.DOCUMENTS_STEPS[:position], "before-erasure"),
                            (erasure.DOCUMENTS_STEPS[:position + 1], "before-resume")):
            c, o = self.doc_connections(done=list(done), request_exists=True)
            with self.subTest(done=done):
                env = self.eraser(c, o).execute_order(self.D, doc_order)
                self.assertEqual(c.opened, [])
                self.assertEqual(env["document_verification"], {"status": "verified", "basis": basis, "failures": []})
            c, o = self.doc_connections(done=list(done), request_exists=True, after_changes={"byte_length": 1})
            with self.subTest(done=done, changed=True):
                env = self.eraser(c, o).execute_order(self.D, doc_order)
                self.assertEqual(env["document_verification"]["failures"], ["byte_length changed"])
        # A closed request replays its stored receipt: the absolute checks run, nothing is compared.
        c, o = self.doc_connections(closed=True, receipt={"ref": self.DOC_REF, "closed": True},
                                    after_changes={"byte_length": 1})
        env = self.eraser(c, o).execute_order(self.D, doc_order)
        self.assertEqual(env["receipt"], {"ref": self.DOC_REF, "closed": True})
        self.assertEqual(env["document_verification"], {"status": "verified", "basis": "none", "failures": []})
        c, o = self.doc_connections(closed=True, receipt={"ref": self.DOC_REF}, filename_after="leaked.pdf")
        env = self.eraser(c, o).execute_order(self.D, doc_order)
        self.assertEqual(env["document_verification"]["failures"], ["document metadata not cleared"])
        # A note order's envelope keeps its NM D-4 shape.
        c, o = self.connections()
        self.assertNotIn("document_verification", self.eraser(c, o).execute_order(self.D, self.parse(self.sign())))

    def test_cli_exits_with_the_verification_warning_code_and_still_prints_the_receipt(self):
        self.write_order(self.sign(rsh=self.doc_sha256))
        code, payload, _ = self.run_cli(conns=self.doc_connections(after_changes={"byte_length": 1}))
        self.assertEqual(code, erasure.EXIT_VERIFICATION_WARNING)
        self.assertEqual(code, 4)
        self.assertTrue(payload["ok"])
        self.assertNotIn("refused", payload)
        self.assertEqual(payload["document_verification"]["failures"], ["byte_length changed"])
        code, payload, _ = self.run_cli(conns=self.doc_connections())
        self.assertEqual((code, payload["document_verification"]["status"]), (0, "verified"))

    def test_requester_receipt_view_is_non_disclosing_and_cites_backup_deadline(self):
        doc_order = self.parse(self.sign(rsh=self.doc_sha256))
        c_dedup, o_dedup = self.doc_connections(retained_cas=1, retained_objects=1, backup_deadline="2026-11-24T00:00:00+00:00")
        c_unique, o_unique = self.doc_connections(retained_cas=0, retained_objects=0, backup_deadline="2026-11-24T00:00:00+00:00")
        env_dedup = self.eraser(c_dedup, o_dedup).execute_order(self.D, doc_order)
        env_unique = self.eraser(c_unique, o_unique).execute_order(self.D, doc_order)

        req_dedup = erasure.requester_receipt_view(env_dedup)
        req_unique = erasure.requester_receipt_view(env_unique)

        self.assertIn("no copy remains reachable through this record", req_dedup["statement"])
        self.assertEqual(req_dedup["statement"], req_unique["statement"])
        self.assertEqual(req_dedup["erased_components"], ["record", "derived_text", "chunks", "lexical_rows", "projections"])
        self.assertEqual(req_dedup["backup_retention_days"], 7)
        self.assertEqual(req_dedup["backup_deadline"], "2026-11-24T00:00:00+00:00")
        for forbidden in ("retained_shared", "retainedShared", "commitments", "ref"):
            self.assertNotIn(forbidden, req_dedup)
        # Modulo receipt_id and receipt_sha256, requester views for deduped vs unreferenced bytes are identical!
        stripped_dedup = {k: v for k, v in req_dedup.items() if k not in ("receipt_id", "receipt_sha256")}
        stripped_unique = {k: v for k, v in req_unique.items() if k not in ("receipt_id", "receipt_sha256")}
        self.assertEqual(stripped_dedup, stripped_unique)

    def test_admin_order_view_records_referenced_elsewhere_without_naming_where(self):
        doc_order = self.parse(self.sign(rsh=self.doc_sha256))
        c_dedup, o_dedup = self.doc_connections(retained_cas=1, retained_objects=1)
        c_unique, o_unique = self.doc_connections(retained_cas=0, retained_objects=0)
        env_dedup = self.eraser(c_dedup, o_dedup).execute_order(self.D, doc_order)
        env_unique = self.eraser(c_unique, o_unique).execute_order(self.D, doc_order)

        adm_dedup = erasure.admin_order_view(env_dedup)
        adm_unique = erasure.admin_order_view(env_unique)
        self.assertEqual(adm_dedup["bytes_status"], "bytes retained: referenced elsewhere")
        self.assertTrue(adm_dedup["retained_shared"])
        self.assertNotIn("compartment", json.dumps(adm_dedup).lower())
        self.assertEqual(adm_unique["bytes_status"], "bytes removed")
        self.assertFalse(adm_unique["retained_shared"])

    def test_cli_run_executes_signed_document_erasure_order_and_top_level_reexport_is_explicit(self):
        import relaybrain.erasure as top_erasure

        self.write_order(self.sign(rsh=self.doc_sha256))
        receipt_file = self.root / "doc-receipt.json"
        code, payload, connects = self.run_cli(
            "--receipt-out",
            str(receipt_file),
            conns=self.doc_connections(),
        )
        self.assertEqual(code, 0, payload)
        self.assertEqual(len(connects), 2)
        self.assertEqual(payload["ref_sha256"], self.doc_sha256)
        self.assertIn("governor_document_proposals", payload["additional_residuals"])
        written = json.loads(receipt_file.read_text(encoding="utf-8"))
        self.assertEqual(written, payload)
        for name in (
            "Eraser",
            "ErasureRefused",
            "VerifiedOrder",
            "parse_order",
            "receipt_envelope",
            "requester_receipt_view",
            "admin_order_view",
            "DOCUMENTS_STEPS",
        ):
            self.assertIs(getattr(top_erasure, name), getattr(erasure, name))


if __name__ == "__main__":
    unittest.main()
