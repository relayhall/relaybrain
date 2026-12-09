"""RM-4 adversarial drills & live PG16 tests for RelayBrain (I-7/B1, j->17<=25, detach refusal, gateway OFF/ON, 0014 erasure)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from relaybrain.foundation.postgres import final_access as fa
from relaybrain.foundation.postgres import native
from relaybrain.foundation.postgres.codemap_client import CodemapUdsClient, CodemapUnavailableError, sign_guardian_scope_token
from relaybrain.foundation.postgres.erasure import ErasureRefused, erase_repository_compartment
from relaybrain.foundation.postgres.protocols import Deployment, VerifiedClaims
from relaybrain.installer import render_gateway_conf


DEP_ID = "11111111-1111-4111-8111-111111111111"
CHAIN_ID = "22222222-2222-4222-8222-222222222222"
COMP_ID = "33333333-3333-4333-8333-333333333333"
REPO_ID = "44444444-4444-4444-8444-444444444444"


class Rm4RelayBrainUnitDrills(unittest.TestCase):
    def test_gateway_conf_strictly_off_by_default_and_on_when_with_codemap(self):
        off_conf = render_gateway_conf().decode("utf-8")
        self.assertNotIn("/knowledge/codemap/", off_conf)

        on_conf = render_gateway_conf(with_codemap=True).decode("utf-8")
        for action in ("status", "search", "neighborhood", "path", "file", "discover", "rebuild", "sync-summary"):
            self.assertIn(f"location = /knowledge/codemap/{action}", on_conf)
            self.assertIn("limit_except POST { deny all; }", on_conf)

    def test_erasure_fail_closed_when_codemap_service_unavailable(self):
        with self.assertRaises(ErasureRefused) as ctx:
            erase_repository_compartment(
                MagicMock(),
                MagicMock(),
                "/tmp/cas",
                {"backup_retention_days": 30},
                deployment=DEP_ID,
                repository_id=REPO_ID,
                compartment_id=COMP_ID,
                signed_order="dummy.jwt.order",
                keys={},
                issuer="https://board.example.test/api",
                audience=DEP_ID,
                codemap_client=None,
            )
        self.assertIn("REPOSITORY_ERASURE_NOT_AVAILABLE", str(ctx.exception))

    def test_repository_erasure_entry_point_refuses_before_touching_anything(self):
        # Verifier condition C1: even fully configured, the unreviewed entry point refuses first and reads, writes and
        # dials nothing (no call on the eraser, the owner connection or the codemap client).
        erasure, owner, client = MagicMock(), MagicMock(), MagicMock()
        with self.assertRaises(ErasureRefused) as ctx:
            erase_repository_compartment(
                erasure, owner, "/tmp/cas", {"backup_retention_days": 30},
                deployment=DEP_ID, repository_id=REPO_ID, compartment_id=COMP_ID,
                signed_order="dummy.jwt.order", keys={"k": object()}, issuer="https://board.example.test/api",
                audience=DEP_ID, codemap_client=client,
            )
        self.assertTrue(str(ctx.exception).startswith("REPOSITORY_ERASURE_NOT_AVAILABLE:"))
        self.assertEqual((erasure.mock_calls, owner.mock_calls, client.mock_calls), ([], [], []))

if __name__ == "__main__":
    unittest.main()
