import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from relaybrain.foundation.postgres.lifecycle_capabilities import (CapabilityLifecycleConsumer, LIFECYCLE_APPLY_KEYS,
                                                                   project_for_apply)
from relaybrain.foundation.postgres.protocols import AuthorityUnavailable


class CapabilityAdapterTests(unittest.TestCase):
    def consumer(self):
        obj = object.__new__(CapabilityLifecycleConsumer)
        obj.config = "v1"
        obj.admission = SimpleNamespace(minimum_lifetime=60)
        return obj

    def test_parameterized_apply_only(self):
        with patch("relaybrain.foundation.postgres.lifecycle_capabilities._one", return_value={"generation": 1, "replayed": False}) as query:
            result = self.consumer()._apply_verified(object(), {"label": "untrusted"}, "a"*64)
            self.assertFalse(result["replayed"])
            sql, args = query.call_args.args[1:]
            self.assertEqual(sql, "SELECT generation,replayed FROM rb_authority.lifecycle_apply_v2(%s::jsonb,%s::jsonb,%s,%s,%s)")
            self.assertIsNone(args[1]);self.assertEqual(args[2:], ("a"*64, "v1", 60))

    def test_bad_result_refused(self):
        for result in [None, {"generation": True, "replayed": False}, {"generation": 1, "replayed": 1}]:
            with self.subTest(result=result):
                with patch("relaybrain.foundation.postgres.lifecycle_capabilities._one", return_value=result):
                    with self.assertRaises(AuthorityUnavailable):
                        self.consumer()._apply_verified(object(), {}, "a"*64)


class ThirteenKeyProjectionTests(unittest.TestCase):
    """E438(4): lifecycle_apply receives only the 13 (v1) or 14 (v2) keys 0025 admits; derived from the SQL, not copied."""

    def sql_key_sets(self):
        import re
        from pathlib import Path
        sql = (Path(__file__).resolve().parents[1]
               / "src/relaybrain/foundation/postgres/sql/0025_lifecycle_schema_v2_group_spaces.sql").read_text("utf-8")
        body = sql.split("CREATE OR REPLACE FUNCTION rb_authority.lifecycle_apply(", 1)[1].split("$fn$;", 1)[0]
        block = body.split("expected_keys :=", 1)[1].split("END;", 1)[0]
        arrays = re.findall(r"ARRAY\[([^\]]*)\]", block)
        self.assertEqual(len(arrays), 2, "lifecycle_apply defines the v2 and v1 top-level key sets")
        v2_keys = re.findall(r"'([a-z_]+)'", arrays[0])
        v1_keys = re.findall(r"'([a-z_]+)'", arrays[1])
        return v1_keys, v2_keys

    def sql_keys(self):
        return self.sql_key_sets()[0]

    def payload(self, **extra):
        base = {"schema_version": 1, "iss": "issuer", "aud": "audience", "iat": 1, "exp": 61, "generation": 7,
                "complete": True, "source_config_version": "v1", "accounts": [{"id": "A"}], "projects": [],
                "groups": [], "personal_consents": [], "actor_ref": "synthetic"}
        base.update(extra)
        return base

    def test_the_projected_keys_are_exactly_the_keys_0025_admits(self):
        v1_keys, v2_keys = self.sql_key_sets()
        self.assertEqual(len(v1_keys), 13)
        self.assertEqual(len(v2_keys), 14)
        self.assertEqual(sorted(LIFECYCLE_APPLY_KEYS), sorted(v2_keys))
        self.assertEqual(len(set(LIFECYCLE_APPLY_KEYS)), 14)

    def test_a_fourteen_key_v1_snapshot_reaches_sql_with_thirteen_keys_and_unchanged_values(self):
        payload = self.payload(shared_writers=[{"scope": "organisation", "accounts": ["A"]}], future_element={"x": 1})
        with patch("relaybrain.foundation.postgres.lifecycle_capabilities._one", return_value={"generation": 7, "replayed": False}) as query:
            CapabilityAdapterTests.consumer(self)._apply_verified(object(), payload, "b" * 64)
        sent = json.loads(query.call_args.args[2][0])
        self.assertEqual(set(sent), set(self.sql_keys()))
        self.assertNotIn("shared_writers", sent)
        self.assertNotIn("group_spaces", sent)
        self.assertNotIn("future_element", sent)
        self.assertEqual(sent, {k: payload[k] for k in self.sql_keys()})
        self.assertEqual(json.loads(query.call_args.args[2][1]), payload["shared_writers"]);self.assertEqual(query.call_args.args[2][2], "b" * 64, "the digest stays the signed snapshot's digest")
        self.assertIn("shared_writers", payload, "the caller's verified payload is not modified")

    def test_a_v2_snapshot_projects_all_fourteen_keys_including_group_spaces(self):
        _v1_keys, v2_keys = self.sql_key_sets()
        payload = self.payload(
            schema_version=2,
            group_spaces=[{"id": "G", "label": "Group G", "active": True, "grants": []}],
            shared_writers=[{"scope": "organisation", "accounts": ["A"]}],
        )
        with patch("relaybrain.foundation.postgres.lifecycle_capabilities._one", return_value={"generation": 7, "replayed": False}) as query:
            CapabilityAdapterTests.consumer(self)._apply_verified(object(), payload, "c" * 64)
        sent = json.loads(query.call_args.args[2][0])
        self.assertEqual(set(sent), set(v2_keys))
        self.assertNotIn("shared_writers", sent)
        self.assertEqual(sent, {k: payload[k] for k in v2_keys})

    def test_a_missing_key_is_not_invented(self):
        payload = self.payload()
        del payload["actor_ref"]
        self.assertEqual(set(project_for_apply(payload)), set(self.sql_keys()) - {"actor_ref"})

    def test_projection_runs_inside_apply_only_after_verification(self):
        import inspect
        from relaybrain.foundation.postgres import lifecycle
        receive = inspect.getsource(lifecycle.SerialLifecycleConsumer.receive)
        # F-2: receive hands the VERIFIED payload to the bounded apply, whose every attempt calls _apply_verified.
        self.assertLess(receive.index("verify_snapshot(raw,"), receive.index("self._apply_bounded(payload,digest)"))
        bounded = inspect.getsource(lifecycle.SerialLifecycleConsumer._apply_bounded)
        self.assertIn("return self._apply_verified(c, payload, digest)", bounded)


class BindingAdmissionTests(unittest.TestCase):
    def test_mismatch_stops_before_lease(self):
        obj = object.__new__(CapabilityLifecycleConsumer)
        obj.connection = object()
        obj.deployment = "00000000-0000-0000-0000-000000000001"
        obj._stopped = False
        with patch("relaybrain.foundation.postgres.lifecycle_capabilities._transaction") as tx:
            tx.return_value.__enter__.return_value = object()
            with patch("relaybrain.foundation.postgres.lifecycle_capabilities._one", return_value={"matches": False}):
                with patch("relaybrain.foundation.postgres.lifecycle.SerialLifecycleConsumer.__enter__") as parent:
                    with self.assertRaises(AuthorityUnavailable):
                        obj.__enter__()
                    parent.assert_not_called()
                    self.assertTrue(obj._stopped)

    def test_match_delegates_unchanged_lease(self):
        obj = object.__new__(CapabilityLifecycleConsumer)
        obj.connection = object()
        obj.deployment = "00000000-0000-0000-0000-000000000001"
        with patch("relaybrain.foundation.postgres.lifecycle_capabilities._transaction"):
            with patch("relaybrain.foundation.postgres.lifecycle_capabilities._one", return_value={"matches": True}) as query:
                with patch("relaybrain.foundation.postgres.lifecycle.SerialLifecycleConsumer.__enter__", return_value=obj) as parent:
                    self.assertIs(obj.__enter__(), obj)
                    parent.assert_called_once()
                    self.assertEqual(query.call_args.args[2], (obj.deployment,))


class SqlGrantBoundaryRegression(unittest.TestCase):
    def test_project_grants_do_not_require_personal_consent_fields(self):
        from pathlib import Path
        sql = (Path(__file__).resolve().parents[1] / "deployment/lifecycle-capabilities/capabilities.sql").read_text()
        project = sql.split("FOR g IN SELECT value FROM jsonb_array_elements(item->'grants') LOOP", 1)[1].split("END LOOP;", 1)[0]
        personal = sql.split("FOR g IN SELECT value FROM jsonb_array_elements(payload->'personal_consents') LOOP", 1)[1].split("END LOOP;", 1)[0]
        self.assertIn("lifecycle_text(g->'subject_id')", project)
        for field in ("owner_id", "reader_id"):
            self.assertNotIn("lifecycle_text(g->'" + field + "')", project)
            self.assertIn("lifecycle_text(g->'" + field + "')", personal)
