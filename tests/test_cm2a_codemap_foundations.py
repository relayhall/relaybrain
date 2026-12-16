"""CodeMap v2 slice CM-2a (RelayBrain migration 0028, selector-v2 CodeMap flags, the snapshot's `repositories` element).

Pure tests, no database (tests/test_0028_codemap_foundations_live.py runs the migration on PostgreSQL 16):
- the snapshot verifier accepts every `valid` and refuses every `invalid` element of the core contract fixture
  lifecycle-repositories-v1 (the elements below are that fixture's, synthetic placeholder data only);
- the lifecycle apply call is byte-identical to the 0027 call unless the snapshot carries `repositories` AND the
  database carries 0028;
- `include_codemap` / `codemap_only` absent or false leave the native search answer byte-identical; true reports the
  CodeMap part as store-unavailable (this build has no CodeMap channel); codemap_only alone is an invalid request;
- 0028's replaced functions are 0027's with exactly the intended change, derived from the registered SQL files.
"""
import base64
import copy
import hashlib
import json
import re
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema.exceptions import ValidationError
from starlette.testclient import TestClient

from relaybrain import lifecycle as relay_lifecycle
from relaybrain.service import validate
from relaybrain.security import Guardian
from relaybrain.foundation.postgres import native as n, final_access as fa, access_release as rel, erasure
from relaybrain.foundation.postgres import lifecycle_capabilities as lc
from relaybrain.foundation.postgres.channel_samples import ChannelSamples
from relaybrain.foundation.postgres.protocols import Deployment

ROOT = Path(__file__).resolve().parents[1]
SQL = ROOT / "src/relaybrain/foundation/postgres/sql"
DEP = "00000000-0000-0000-0000-000000000001"
CHAIN = "00000000-0000-0000-0000-000000000002"
COMP = "00000000-0000-0000-0000-000000000003"

# The core contract fixture lifecycle-repositories-v1 (docs/contracts/knowledge-v2/lifecycle-repositories-v1.json in
# the core): its three valid elements, its invalid patches (applied to the first), the accounts and groups they name.
GROUP_A = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
GROUP_B = "4f5a6b7c-8d9e-4f0a-9b1c-2d3e4f5a6b7c"
USER_A = "6b7c8d9e-0f1a-4b2c-9d3e-4f5a6b7c8d9e"
USER_B = "9e0f1a2b-3c4d-4e5f-8a6b-7c8d9e0f1a2b"
VALID = [
    {"id": "0b8f1a52-6a43-4c55-9a0e-1f2d3c4b5a60", "label": "Example map", "active": True, "enabled": True,
     "url": "https://forge.example.org/team/project.git", "branch": None, "interval_hours": 24, "quiet_window": None,
     "credential_ref": None,
     "grants": [{"subject_type": "group", "subject_id": GROUP_A, "operation": "read",
                 "consent_ref": "attachment:2d3e4f5a-6b7c-4d8e-9f0a-1b2c3d4e5f60"}]},
    {"id": "3e4f5a6b-7c8d-4e9f-8a0b-1c2d3e4f5a6b", "label": "Private map", "active": True, "enabled": False,
     "url": "ssh://git@forge.example.org:2222/team/private.git", "branch": "release/1.x", "interval_hours": 168,
     "quiet_window": "22:00-06:00", "credential_ref": "forge/example-ro",
     "grants": [{"subject_type": "group", "subject_id": GROUP_B, "operation": "read",
                 "consent_ref": "attachment:5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d"},
                {"subject_type": "user", "subject_id": USER_A, "operation": "read",
                 "consent_ref": "attachment:7c8d9e0f-1a2b-4c3d-8e4f-5a6b7c8d9e0f"}]},
    {"id": "8d9e0f1a-2b3c-4d4e-9f5a-6b7c8d9e0f1a", "label": "Scp map", "active": True, "enabled": True,
     "url": "git@forge.example.org:team/scp.git", "branch": "main", "interval_hours": 1, "quiet_window": None,
     "credential_ref": "forge/example-ro",
     "grants": [{"subject_type": "user", "subject_id": USER_B, "operation": "read",
                 "consent_ref": "attachment:0f1a2b3c-4d5e-4f6a-9b7c-8d9e0f1a2b3c"}]},
]
INVALID = [
    ("no grants", {"grants": []}),
    ("a write grant", {"grants": [{"subject_type": "group", "subject_id": GROUP_A, "operation": "write", "consent_ref": "attachment:x"}]}),
    ("a duplicate grant", {"grants": [
        {"subject_type": "group", "subject_id": GROUP_A, "operation": "read", "consent_ref": "attachment:a"},
        {"subject_type": "group", "subject_id": GROUP_A, "operation": "read", "consent_ref": "attachment:b"}]}),
    ("an unknown key", {"credential_value": "never"}),
    ("a url with white space", {"url": "https://forge.example.org/team/a b.git"}),
    ("a url that is not a git url", {"url": "not a url"}),
    ("an interval of zero", {"interval_hours": 0}),
    ("an interval above a week", {"interval_hours": 169}),
    ("a malformed quiet window", {"quiet_window": "25:00-06:00"}),
    ("a credential that is not a forge/ name", {"credential_ref": "secret"}),
    ("an empty label", {"label": ""}),
    ("a label above 256 characters", {"label": "x" * 257}),
    ("an id that is not a UUID", {"id": "repository-1"}),
    ("active is not a boolean", {"active": "yes"}),
]
ACCOUNTS = {USER_A: {"id": USER_A, "active": True}, USER_B: {"id": USER_B, "active": True}}
GROUPS = {GROUP_A: {"id": GROUP_A}, GROUP_B: {"id": GROUP_B}}


class RepositorySectionVerifier(unittest.TestCase):
    def test_every_valid_fixture_element_is_accepted(self):
        out = relay_lifecycle.verify_repositories(copy.deepcopy(VALID), ACCOUNTS, GROUPS)
        self.assertEqual(sorted(out), sorted(r["id"] for r in VALID))
        for element in VALID:
            with self.subTest(element=element["label"]):
                relay_lifecycle.verify_repositories([copy.deepcopy(element)], ACCOUNTS, GROUPS)

    def test_every_invalid_fixture_patch_is_refused(self):
        for name, patch_ in INVALID:
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "repositories_malformed"):
                    relay_lifecycle.verify_repositories([{**copy.deepcopy(VALID[0]), **patch_}], ACCOUNTS, GROUPS)

    def test_the_rules_beyond_the_element_schema(self):
        refused = {
            "a grant on an account the snapshot does not export": [{**VALID[2], "grants": [{**VALID[2]["grants"][0], "subject_id": GROUP_A}]}],
            "a group grant on an unknown group": [{**VALID[0], "grants": [{**VALID[0]["grants"][0], "subject_id": USER_A}]}],
            "a duplicate repository id": [VALID[0], VALID[0]],
            "a missing contract field": [{k: v for k, v in VALID[0].items() if k != "enabled"}],
            "a boolean interval": [{**VALID[0], "interval_hours": True}],
            "not a list": {"0": VALID[0]},
            "above the record limit": [VALID[0]] * (relay_lifecycle.REPOSITORY_LIMIT + 1),
        }
        for name, value in refused.items():
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    relay_lifecycle.verify_repositories(copy.deepcopy(value), ACCOUNTS, GROUPS)
        self.assertEqual(relay_lifecycle.verify_repositories([], ACCOUNTS, GROUPS), {})

    def test_the_provisional_rm1b_fields_are_admitted_typed(self):
        policy = {"owner_principal_id": USER_A, "project_id": "2f0e4d6c-8b1a-4c3e-9d5f-7a6b5c4d3e2f", "registrant": USER_B,
                  "branch_mode": "pinned", "extra_branches": ["develop", "release/2.x"],
                  "release_globs": ["release/*", "v2/*", "hotfix/*", "prod"], "max_tracked_branches": 3}
        relay_lifecycle.verify_repositories([{**VALID[0], **policy}], ACCOUNTS, GROUPS)
        for key, bad in (("owner_principal_id", "nobody"), ("branch_mode", "all"), ("extra_branches", ["a/../b"]),
                         ("extra_branches", ["x"] * 11), ("release_globs", ["*"]), ("release_globs", ["feature/*"]),
                         ("release_globs", ["release/../feature/*"]), ("release_globs", ["users/*"]),
                         ("max_tracked_branches", 11), ("max_tracked_branches", 0)):
            with self.subTest(key=key, value=bad):
                with self.assertRaises(ValueError):
                    relay_lifecycle.verify_repositories([{**VALID[0], **policy, key: bad}], ACCOUNTS, GROUPS)


class SnapshotVerifier(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()

    def signed(self, **extra):
        now = int(time.time())
        payload = {"schema_version": 1, "iss": "iss", "aud": "aud", "iat": now, "exp": now + 30, "generation": 3,
                   "complete": True, "source_config_version": "cfg", "actor_ref": "synthetic",
                   "accounts": [{"id": USER_A, "assertion_sub": "sub-a", "label": "A", "active": True},
                                {"id": USER_B, "assertion_sub": "sub-b", "label": "B", "active": True}],
                   "groups": [{"id": GROUP_A, "assertion_grp": "grp-a", "active": True},
                              {"id": GROUP_B, "assertion_grp": "grp-b", "active": True}],
                   "projects": [], "personal_consents": [], **extra}
        return jwt.encode(payload, self.key, algorithm="EdDSA", headers={"kid": "k", "typ": "rb-lifecycle-snapshot+jwt"}).encode()

    def verify(self, raw):
        return relay_lifecycle.verify_snapshot(raw, {"k": self.key.public_key()}, "iss", "aud", "cfg")

    def test_absent_is_unchanged_present_is_verified_malformed_refuses_the_snapshot(self):
        payload, digest = self.verify(self.signed())
        self.assertNotIn("repositories", payload)
        raw = self.signed(repositories=VALID)
        payload, digest = self.verify(raw)
        self.assertEqual(payload["repositories"], VALID)
        self.assertEqual(digest, hashlib.sha256(raw).hexdigest())
        with self.assertRaises(ValueError):
            self.verify(self.signed(repositories=[{**VALID[0], "grants": []}]))
        # forge_hosts / forge_credentials are not read by RelayBrain and never refuse a snapshot here.
        self.verify(self.signed(repositories=VALID, forge_hosts=[{"x": 1}], forge_credentials="anything"))


class LifecycleApplyCall(unittest.TestCase):
    """The apply call is the 0027 call unless the snapshot carries `repositories` and the database carries 0028."""

    def consumer(self):
        obj = object.__new__(lc.CapabilityLifecycleConsumer)
        obj.config = "cfg"
        obj.admission = SimpleNamespace(minimum_lifetime=30)
        return obj

    def payload(self, **extra):
        return {"schema_version": 1, "iss": "iss", "aud": "aud", "iat": 1, "exp": 31, "generation": 3, "complete": True,
                "source_config_version": "cfg", "accounts": [], "projects": [], "groups": [], "personal_consents": [],
                "actor_ref": "synthetic", **extra}

    def calls(self, payload, supported):
        answers = [{"repositories": supported}, {"generation": 3, "replayed": False}]
        with patch.object(lc, "_one", side_effect=lambda *a: answers.pop(0)) as one:
            self.consumer()._apply_verified(object(), payload, "a" * 64)
        return [c.args[1:] for c in one.call_args_list]

    def test_without_repositories_one_call_and_the_0027_bytes(self):
        payload = self.payload(shared_writers=[{"scope": "organisation", "accounts": []}])
        with patch.object(lc, "_one", return_value={"generation": 3, "replayed": False}) as one:
            self.consumer()._apply_verified(object(), payload, "a" * 64)
        self.assertEqual(one.call_count, 1)
        sql, args = one.call_args.args[1:]
        self.assertEqual(sql, "SELECT generation,replayed FROM rb_authority.lifecycle_apply_v2(%s::jsonb,%s::jsonb,%s,%s,%s)")
        self.assertEqual(args[0], json.dumps(lc.project_for_apply(payload), separators=(",", ":"), allow_nan=False))

    def test_repositories_reach_sql_only_on_a_base_with_0028(self):
        payload = self.payload(repositories=VALID)
        unsupported = self.calls(payload, False)
        self.assertEqual(unsupported[0], (lc.REPOSITORIES_SUPPORTED_SQL,))
        self.assertEqual(unsupported[1][1][0], json.dumps(lc.project_for_apply(payload), separators=(",", ":"), allow_nan=False))
        self.assertNotIn("repositories", json.loads(unsupported[1][1][0]))
        supported = self.calls(payload, True)
        sent = json.loads(supported[1][1][0])
        self.assertEqual(sent["repositories"], VALID)
        self.assertEqual({k: v for k, v in sent.items() if k != "repositories"}, lc.project_for_apply(payload))
        self.assertEqual(supported[1][1][1:], (None, "a" * 64, "cfg", 30))


class SelectorFlags(unittest.TestCase):
    def request(self, **extra):
        return {"protocol_version": 2, "q": "symbol", "limit": 5, "filter": {"version": 2, "kinds": ["docs"]}, **extra}

    def test_schema_admits_the_flags_and_refuses_codemap_only_alone(self):
        for extra in ({}, {"include_codemap": False}, {"include_codemap": True}, {"include_codemap": True, "codemap_only": True},
                      {"include_codemap": True, "codemap_only": False}, {"codemap_only": False}):
            with self.subTest(extra=extra):
                validate("sourceSearchRequest", self.request(**extra))
        for extra in ({"codemap_only": True}, {"include_codemap": False, "codemap_only": True}, {"include_codemap": "yes"},
                      {"codemap_only": 1}):
            with self.subTest(extra=extra):
                with self.assertRaises(ValidationError):
                    validate("sourceSearchRequest", self.request(**extra))
        validate("query", {"protocol_version": 2, "q": "x", "sources": ["codemap", COMP]})
        with self.assertRaises(ValidationError):
            validate("query", {"protocol_version": 2, "q": "x", "sources": ["codemaps"]})

    def test_codemap_flags(self):
        self.assertEqual(n.codemap_flags({}), (False, False))
        self.assertEqual(n.codemap_flags({"include_codemap": False, "codemap_only": False}), (False, False))
        self.assertEqual(n.codemap_flags({"include_codemap": True}), (True, False))
        self.assertEqual(n.codemap_flags({"include_codemap": True, "codemap_only": True}), (True, True))
        with self.assertRaises(ValueError):
            n.codemap_flags({"codemap_only": True})


class Driver:
    compartments = None

    def __init__(self, answer=()):
        self.answer, self.calls = list(answer), 0

    def query(self, *args):
        self.calls += 1
        return list(self.answer)


class Scope:
    def __init__(self, ids):
        self.compartment_ids = tuple(ids)

    def __iter__(self):
        return iter(self.compartment_ids)


def checkout():
    from contextlib import contextmanager

    @contextmanager
    def inner():
        yield object()
    return inner()


class NativeSearchByteIdentity(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.samples = ChannelSamples(DEP, CHAIN, lambda: None)
        self.g = Guardian(None, {"k": self.key.public_key()}, "iss", "aud", "secret", channel_sink=self.samples)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.driver = Driver()
        self.s = n.Source(self.g, Deployment(DEP, "iss", "aud"), CHAIN, checkout, self.tmp.name, [self.driver],
                          ["relaybrain:note"], rel.ClockBounds(0, 0, 0, 1000, 500000000), lambda: True)
        self.addCleanup(self.s.dispatch.close)
        self.f = {"version": 2, "kinds": ["docs"]}

    def prepare(self, scope, **extra):
        r = {"protocol_version": 2, "q": "symbol", "limit": 5, "filter": self.f, **extra}
        owner = n.RequestOwner(self.s, "search", json.dumps(r).encode(), False)
        return self.s._prepare_search(owner, r, self.f, scope)

    def answer(self, prep):
        return prep.body, prep.status, prep.reasons, prep.fingerprint()

    def test_absent_or_false_is_byte_identical_on_every_path(self):
        for scope in (Scope(()), Scope((COMP,))):
            with self.subTest(scope=scope.compartment_ids):
                base = self.answer(self.prepare(scope))
                for extra in ({"include_codemap": False}, {"codemap_only": False}, {"include_codemap": False, "codemap_only": False}):
                    self.assertEqual(self.answer(self.prepare(scope, **extra)), base, extra)
                self.assertEqual(json.loads(base[0])["retrieval"], {"status": "complete", "reasons": []})

    def test_include_codemap_reports_the_codemap_part_unavailable_and_keeps_the_prose_part(self):
        calls = self.driver.calls
        prep = self.prepare(Scope((COMP,)), include_codemap=True)
        self.assertEqual(self.driver.calls, calls + 1, "the prose stores are still asked")
        self.assertEqual((prep.status, prep.reasons), ("partial", ("store-unavailable",)))
        body = json.loads(prep.body)
        self.assertEqual(body["retrieval"], {"status": "partial", "reasons": ["store-unavailable"]})
        validate("sourceSearchResponse", body)
        empty = self.prepare(Scope(()), include_codemap=True)
        self.assertEqual(json.loads(empty.body)["retrieval"], {"status": "partial", "reasons": ["store-unavailable"]})

    def test_codemap_only_skips_every_prose_store(self):
        calls = self.driver.calls
        prep = self.prepare(Scope((COMP,)), include_codemap=True, codemap_only=True)
        self.assertEqual(self.driver.calls, calls, "no prose store is asked")
        self.assertEqual(json.loads(prep.body), {"protocol_version": 2, "results": [],
                                                 "retrieval": {"status": "partial", "reasons": ["store-unavailable"]}})

    def token(self):
        now = int(time.time())
        data = {"iss": "iss", "aud": "aud", "sub": "A", "jti": "j", "act": "relayhall-core", "grp": [], "iat": now,
                "nbf": now - 10, "exp": now + 30}
        return jwt.encode(data, self.key, algorithm="EdDSA", headers={"kid": "k", "typ": "rh-knowledge-assertion+jwt"})

    def test_codemap_only_without_include_codemap_is_an_invalid_request(self):
        denials = []

        def deny(*args, **kwargs):
            denials.append(args)
            return {}
        with patch.object(fa, "deny_request", side_effect=deny):
            with TestClient(n.application(self.s)) as client:
                body = {"protocol_version": 2, "q": "symbol", "limit": 5, "filter": self.f, "assertion": self.token(),
                        "codemap_only": True}
                response = client.post("/knowledge/search", json=body, headers={"authorization": "Bearer secret"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual([d[6] for d in denials], ["invalid_request"])


def function_text(sql, head):
    start = sql.index(head)
    return sql[start:sql.index("END $f$;", start) + len("END $f$;")]


class MigrationText(unittest.TestCase):
    """0028 replaces 0027's functions with exactly the intended change (derived from the registered files)."""

    def setUp(self):
        self.m27 = (SQL / "0027_pg_cutover_parity_and_audit_archive.sql").read_text("utf-8")
        self.m28 = (SQL / "0028_codemap_foundations.sql").read_text("utf-8")
        self.m22 = (SQL / "0022_documents.sql").read_text("utf-8")

    def test_native_scope_and_v2_differ_from_0027_only_by_leaving_repository_compartments_out(self):
        grant_branch = "c.deployment_id=e.id AND c.state='active'\n  JOIN rb_authority.compartment_grants"
        for head27, head28 in (("CREATE OR REPLACE FUNCTION rb_access.native_scope(", "CREATE OR REPLACE FUNCTION rb_access.native_scope("),
                               ("CREATE FUNCTION rb_access.native_scope_v2(", "CREATE OR REPLACE FUNCTION rb_access.native_scope_v2(")):
            with self.subTest(function=head28):
                old = function_text(self.m27, head27)
                self.assertEqual(old.count(grant_branch), 1)
                expected = old.replace(head27, head28).replace(
                    grant_branch, "c.deployment_id=e.id AND c.state='active' AND c.kind<>'repository'\n  JOIN rb_authority.compartment_grants")
                self.assertEqual(function_text(self.m28, head28), expected)

    def test_codemap_scope_is_native_scope_restricted_to_repository_compartments(self):
        scope = function_text(self.m28, "CREATE FUNCTION rb_access.codemap_scope(")
        self.assertIn("p_deployment uuid, p_chain uuid, p_subject text, p_groups text[], p_issuer text, p_audience text", scope)
        self.assertIn("c.state='active' AND c.kind='repository'", scope)
        self.assertNotIn("c.kind='base'", scope)
        self.assertNotIn("UNION", scope)

    def test_the_erasure_base_tables_are_0022s_and_the_executor_knows_them(self):
        def array(text):
            return re.findall(r"'([a-z_]+\.[a-z_]+)'", text.split("ARRAY[", 1)[1].split("]", 1)[0])
        before = array(self.m22.split("CREATE OR REPLACE FUNCTION rb_erasure.affected_tables()", 1)[1])
        base = array(self.m28.split("CREATE FUNCTION rb_erasure.base_affected_tables()", 1)[1])
        self.assertEqual(base, before)
        self.assertEqual(tuple(base), erasure.DOCUMENTS_AFFECTED_TABLES)

    def test_the_repository_grant_check_probes_a_subject_set_built_once(self):
        """R2 (review N1): no per-grant scan of the accounts or groups. The subject set is built once, before the record
        loop; inside the loop a grant is one `subjects ?` probe, and no statement reads payload->'accounts'/'groups'."""
        start = self.m28.index("CREATE OR REPLACE FUNCTION rb_authority.lifecycle_apply_v2(")
        body = self.m28[start:self.m28.index("END $fn$;", start)]
        block = body[body.index(" IF payload ? 'repositories' THEN"):body.index(" SELECT a.generation, a.replayed INTO applied")]
        build, loop = block.split("  FOR item IN SELECT value FROM jsonb_array_elements(repos) LOOP", 1)
        self.assertEqual(build.count("jsonb_object_agg"), 1)
        self.assertIn("jsonb_array_elements(payload->'accounts')", build)
        self.assertIn("jsonb_array_elements(payload->'groups')", build)
        self.assertNotIn("payload->", loop.replace("payload->'repositories'", ""))
        self.assertEqual(loop.count("NOT subjects ? "), 1)
        apply_ = body[body.index(" SELECT a.generation, a.replayed INTO applied"):]
        self.assertNotIn("payload->'accounts'", apply_)
        self.assertNotIn("payload->'groups'", apply_)

    def test_lifecycle_apply_v2_keeps_every_0027_statement_in_order(self):
        def body(sql, head):
            start = sql.index(head)
            return [line for line in sql[start:sql.index("END $fn$;", start)].splitlines() if line.strip()]
        old = body(self.m27, "CREATE FUNCTION rb_authority.lifecycle_apply_v2(")
        new = body(self.m28, "CREATE OR REPLACE FUNCTION rb_authority.lifecycle_apply_v2(")
        renamed = {
            "CREATE FUNCTION rb_authority.lifecycle_apply_v2(": "CREATE OR REPLACE FUNCTION rb_authority.lifecycle_apply_v2(",
            " SELECT g.generation, g.replayed INTO applied": " SELECT a.generation, a.replayed INTO applied",
            " FROM rb_authority.lifecycle_apply(payload - 'shared_writers', token_digest, expected_config, minimum_lifetime) AS g;":
                " FROM rb_authority.lifecycle_apply(payload - 'shared_writers' - 'repositories', token_digest, expected_config, minimum_lifetime) AS a;",
        }
        position = 0
        for line in old:
            line = renamed.get(line, line)
            self.assertIn(line, new[position:], line)
            position = new.index(line, position) + 1


if __name__ == "__main__":
    unittest.main()
