"""The note neighbourhood read without a database (notes design v1.2 section 6, slice D-3).

The statements themselves run in tests/test_note_neighbourhood_live.py. Here:
- the registered migration sql/0020_note_neighbourhood.sql carries the direct statements, rendered, byte for byte, and
  is registered at exactly the approved bytes (owner ruling E613), its provisioning file moved unchanged into
  deployment/target-roles;
- the request shape, the cursor, and the request fingerprint's own domain;
- the release: final_access.finalize over a neighbourhood page audits tool 'get' with every released ref (the start
  and the page) in element 17, applies no compartment narrowing to the neighbours, and refuses the WHOLE answer when
  one released note changed or left the scope (element 17 empty);
- the route: POST /knowledge/notes/neighbourhood is channel-protected, audits a malformed body as a private 'request'
  denial, answers a refused start note with the get refusal's exact bytes, and hands finalize a 'get' attempt.
"""
import unittest.mock as _s0b_mock
from relaybrain.foundation.postgres import native as _s0b_native
import hashlib
import json
import tempfile
import time
import unittest
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient

from relaybrain.security import Guardian
from relaybrain.foundation.postgres import access_encoding as enc
from relaybrain.foundation.postgres import access_release as rel
from relaybrain.foundation.postgres import final_access as fa
from relaybrain.foundation.postgres import migrations
from relaybrain.foundation.postgres import native as n
from relaybrain.foundation.postgres import neighbourhood as nb
from relaybrain.foundation.postgres import owner_only
from relaybrain.foundation.postgres.channel_samples import ChannelSamples
from relaybrain.foundation.postgres.protocols import Deployment, PrefilterScope, VerifiedClaims

ROOT = Path(__file__).resolve().parents[1]
SQL_DIR = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql"
PROPOSAL_DIR = ROOT / "docs" / "proposals" / "0020-note-neighbourhood"      # only the review record stays here
MIGRATION = SQL_DIR / "0020_note_neighbourhood.sql"
PROVISIONING = ROOT / "deployment" / "target-roles" / "provision-neighbourhood.sql"
# The owner approved these files (E613) at exactly these bytes; any change voids the approval. Literals, independent
# of migrations.REGISTRY, so a registry entry that follows an edited file still fails.
APPROVED_0020 = "4fd9b319855dea05f2e42ccb44f485ff58aa0cc4472196c3668dc17e20cc33a1"
APPROVED = {MIGRATION: APPROVED_0020,
            PROVISIONING: "7299e336b3eb58078440fe08dd382a58ceab3f80b7da4761fc910a7ce7c2c571",
            PROPOSAL_DIR / "README.md": "2037d23a6488053e89413970edfba3d4a62922f239ed0c72bd0d95079bc13d57"}
DEP = "00000000-0000-0000-0000-000000000001"
CHAIN = "00000000-0000-0000-0000-000000000002"
COMP = "00000000-0000-0000-0000-000000000003"
OTHER = "00000000-0000-0000-0000-000000000004"
H = "a" * 64
START = "note/" + "1" * 32
NEAR = "note/" + "2" * 32
FAR = "note/" + "3" * 32
REFUSED = b'{"protocol_version":2,"status":"refused","code":"refused"}'


def head(ref, compartment=COMP, version=1):
    return enc.Head(ref, compartment, version, H, 4, "title " + ref[-4:], "label", "docs", "relaybrain:note-note")


class ProposalTests(unittest.TestCase):
    def test_the_proposal_carries_the_direct_statements_exactly(self):
        text = MIGRATION.read_text("utf-8")
        for statement in (nb.STATEMENT, nb.REFERENCES):
            rendered = nb.capability_sql(statement)
            self.assertNotIn("%(", rendered)
            self.assertEqual(text.count(" RETURN QUERY\n" + rendered + ";\nEND $f$;"), 1)
        self.assertIn("relaybrain_lexical_owner", PROVISIONING.read_text("utf-8"))

    def test_the_registered_0020_bytes_are_the_approved_bytes(self):
        # The file on disk, the bytes the runner loads, the registry row and the registry file all carry the approved
        # sha256; if any of them ever differs, this fails.
        self.assertEqual(hashlib.sha256(MIGRATION.read_bytes()).hexdigest(), APPROVED_0020)
        self.assertEqual(hashlib.sha256(migrations.registered_migration(20).sql).hexdigest(), APPROVED_0020)
        self.assertEqual(migrations.REGISTRY[20], ("0020_note_neighbourhood.sql", APPROVED_0020))
        entry = json.loads((SQL_DIR / "registry.json").read_text("utf-8"))["20"]
        self.assertEqual(entry, {"file": "0020_note_neighbourhood.sql", "sha256": APPROVED_0020})

    def test_the_approved_files_are_byte_identical_to_the_approval(self):
        for path, digest in APPROVED.items():
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, path.name)

    def test_20_is_registered_after_19_and_nothing_is_reserved(self):
        self.assertEqual(dict(migrations.RESERVED), {})   # 0024 (E854) registered at its approved bytes (P-2718)
        self.assertEqual(sorted(migrations.REGISTRY), list(range(1, 38)))
        snapshot = json.loads((SQL_DIR / "schema-snapshots.json").read_text("utf-8"))["versions"]["20"]
        self.assertEqual(snapshot["file"], "0020_note_neighbourhood.sql")
        self.assertEqual(sorted(p.name for p in PROPOSAL_DIR.iterdir()), ["README.md"])
        for name, only in (("0020_note_neighbourhood.sql", MIGRATION), ("provision-neighbourhood.sql", PROVISIONING)):
            copies = [p for top in ("src", "deployment", "docs", "scripts", "tests") for p in (ROOT / top).rglob(name)]
            self.assertEqual(copies, [only])


class RequestTests(unittest.TestCase):
    def request(self, **changes):
        r = {"protocol_version": 2, "assertion": "a.b.c", "ref": START, "compartment_id": COMP,
             "filter": {"version": 2, "kinds": ["docs"]}}
        r.update(changes)
        return {k: v for k, v in r.items() if v is not None}

    def test_depth_and_cursor(self):
        self.assertEqual(nb.request(self.request()), (1, None))
        self.assertEqual(nb.request(self.request(depth=2, after="2:" + NEAR)), (2, (2, NEAR)))
        self.assertEqual(nb.request(self.request(depth=2, after="1:" + NEAR)), (2, (1, NEAR)))
        self.assertEqual(nb.cursor(2, FAR), "2:" + FAR)
        for bad in ({"depth": 0}, {"depth": 3}, {"depth": True}, {"depth": "1"}, {"after": "2:" + NEAR},
                    {"after": "1:doc/x"}, {"after": "1:" + NEAR + "0"}, {"after": 1}, {"extra": 1},
                    {"protocol_version": 1}, {"protocol_version": True}, {"compartment_id": "x"}, {"ref": ""}, {"assertion": ""}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                nb.request(self.request(**bad))

    def test_the_fingerprint_has_its_own_domain(self):
        base = dict(reference=START, compartment=COMP, depth=1)
        one = enc.neighbourhood_fingerprint(DEP, "a.b.c", H, **base)
        get = enc.request_fingerprint(DEP, "get", "a.b.c", H, reference=START, compartment=COMP, limit_bytes=1)
        self.assertNotEqual(one, get)
        self.assertNotEqual(one, enc.neighbourhood_fingerprint(DEP, "a.b.c", H, **{**base, "depth": 2}))
        self.assertNotEqual(one, enc.neighbourhood_fingerprint(DEP, "a.b.c", H, **base, after=(1, NEAR)))
        self.assertNotEqual(one, enc.neighbourhood_fingerprint(DEP, "a.b.d", H, **base))
        with self.assertRaises(ValueError):
            enc.neighbourhood_fingerprint(DEP, "a.b.c", H, **base, after=(2, NEAR))

    def test_the_result_fingerprint_bounds_a_page(self):
        heads = tuple(head("note/%032x" % i) for i in range(1, 26))
        enc.result_fingerprint("neighbourhood", heads, b"{}")
        enc.result_fingerprint("neighbourhood", heads[:1], b"{}")
        for bad in ((), heads + (head("note/" + "f" * 32),)):
            with self.assertRaises(ValueError):
                enc.result_fingerprint("neighbourhood", bad, b"{}")
        with self.assertRaises(ValueError):
            enc.result_fingerprint("neighbourhood", heads[:1], b"{}", status="partial", reasons=("deadline",))


class ReleaseTests(unittest.TestCase):
    """final_access.finalize over a neighbourhood page; its SQL is a pure fake, as in test_foundation_access."""
    def setUp(self):
        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.deployment = Deployment(DEP, "issuer", "audience")
        self.attempt = fa.Attempt("00000000-0000-0000-0000-0000000000a1", H, "get", H,
                                  VerifiedClaims("issuer", "audience", "s", ()), ("s", "jti", "issuer", "audience", "relayhall-core"),
                                  None, (), ("docs",), (), None)
        self.heads = (head(START), head(NEAR, OTHER), head(FAR))
        self.prepared = fa.Prepared("neighbourhood", self.heads, b'{"status":"neighbourhood"}')
        self.scope = PrefilterScope(DEP, "s", (COMP, OTHER), 1, 1, 1, 1, self.now, "read")
        self.observation = dict(mapping_epoch=1, mapping_version=1, acl_epoch=1, authority_generation=1, denied=False,
                                authority_expires_at=self.now + timedelta(seconds=60), checked_at=self.now)

    def finalize(self, current=None, scope=None, attempt=None):
        current = current or {h.reference: h for h in self.heads}
        inserts = []

        class Cursor:
            def execute(self, sql, args):
                inserts.append(args)

        @contextmanager
        def transaction(connection):
            yield Cursor()

        def one(c, sql, args=()):
            if "FOR SHARE" in sql: return {"id": DEP}
            if "SELECT initialized" in sql: return {"initialized": True}
            if "encode(digest" in sql: return {"sequence": 0, "digest": H}
            if "SELECT d.mapping_epoch" in sql: return self.observation
            if " AS fresh" in sql: return {"fresh": True}
            raise AssertionError("unexpected SQL")
        with patch.object(fa, "_transaction", transaction), patch.object(fa, "_one", one), \
                patch.object(fa, "_existing", return_value=None), \
                patch.object(fa, "resolve_current", return_value=scope or self.scope), \
                patch.object(fa, "_head", side_effect=lambda c, d, ref, repository=None: current.get(ref)),                 patch.object(owner_only, "is_hidden", return_value=False):      # no imported object here (E1439 (1))
            try:
                return fa.finalize(object(), self.deployment, CHAIN, attempt or self.attempt, self.prepared,
                                   assertion_current=lambda: True), inserts
            except fa.AuditedDenied as denied:
                return denied, inserts

    @staticmethod
    def audit(inserts):
        return json.loads(inserts[0][12])

    def test_a_page_is_audited_as_a_get_with_every_released_ref(self):
        envelope, inserts = self.finalize()
        self.assertIsInstance(envelope, rel.Envelope)
        body = self.audit(inserts)
        self.assertEqual((body[7], body[8], body[9]), ("get", "allow", "allowed"))
        self.assertEqual(body[17], [START, NEAR, FAR])          # the start note first, then the page, as released

    def test_one_changed_or_hidden_note_refuses_the_whole_answer(self):
        cases = ({NEAR: None}, {NEAR: replace(self.heads[1], version=2)}, {FAR: replace(self.heads[2], compartment=DEP)})
        for change in cases:
            with self.subTest(change=change):
                current = {h.reference: h for h in self.heads}
                current.update(change)
                denied, inserts = self.finalize(current)
                self.assertIsInstance(denied, fa.AuditedDenied)
                self.assertIn(denied.reason, ("content_refused", "content_changed"))
                self.assertEqual(self.audit(inserts)[17], [])
        denied, inserts = self.finalize(scope=replace(self.scope, compartment_ids=(COMP,)))
        self.assertEqual((denied.reason, self.audit(inserts)[17]), ("content_refused", []))

    def test_no_compartment_narrowing_reaches_the_neighbours(self):
        # A get narrows to its own Compartment; a neighbourhood attempt must not, or a neighbour elsewhere refuses it.
        denied, _ = self.finalize(attempt=replace(self.attempt, compartments=(COMP,)))
        self.assertIsInstance(denied, fa.AuditedDenied)


class RouteTests(unittest.TestCase):
    def setUp(self):
        _s0b = _s0b_mock.patch.object(_s0b_native, "wire_catalog", lambda _source, _ids: {}); _s0b.start(); self.addCleanup(_s0b.stop)  # S0b: this fake checkout serves no compartment catalog read
        self.key = Ed25519PrivateKey.generate()
        self.samples = ChannelSamples(DEP, CHAIN, lambda: None)
        self.g = Guardian(None, {"k": self.key.public_key()}, "iss", "aud", "secret", channel_sink=self.samples)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.s = n.Source(self.g, Deployment(DEP, "iss", "aud"), CHAIN, self.checkout, self.tmp.name, [object()],
                          ["relaybrain:note-note"], rel.ClockBounds(0, 0, 0, 1000, 500000000), lambda: True)
        self.addCleanup(self.s.dispatch.close)

    @contextmanager
    def checkout(self):
        yield object()

    def token(self):
        now = int(time.time())
        data = {"iss": "iss", "aud": "aud", "sub": "A", "jti": "j", "act": "relayhall-core", "grp": [], "iat": now,
                "nbf": now - 10, "exp": now + 30}
        return jwt.encode(data, self.key, algorithm="EdDSA", headers={"kid": "k", "typ": "rh-knowledge-assertion+jwt"})

    def body(self, **changes):
        r = {"protocol_version": 2, "assertion": self.token(), "ref": START, "compartment_id": COMP,
             "filter": {"version": 2, "kinds": ["docs"]}, "depth": 2}
        r.update(changes)
        return json.dumps({k: v for k, v in r.items() if v is not None}).encode()

    def post(self, client, content, auth=True):
        return client.post("/knowledge/notes/neighbourhood", content=content,
                           headers={"authorization": "Bearer secret"} if auth else {})

    def test_the_route_is_channel_protected_and_denies_privately(self):
        records = []
        with patch.object(fa, "deny_request", side_effect=lambda *a, **k: records.append((a, k)) or {}):
            with TestClient(n.application(self.s)) as client:
                self.assertEqual(self.post(client, self.body(), auth=False).status_code, 401)
                self.assertEqual(client.get("/knowledge/notes/neighbourhood", headers={"authorization": "Bearer secret"}).status_code, 405)
                self.assertEqual(self.post(client, b"{private").status_code, 400)
                self.assertEqual(self.post(client, self.body(depth=3)).status_code, 400)
        self.assertEqual([r[0][5] for r in records], ["request", "get"])
        self.assertNotIn("private", repr(records))

    def test_a_refused_start_answers_the_get_refusal_bytes(self):
        scope = PrefilterScope(DEP, "A", (COMP,), 1, 1, 1, 1, datetime.now(timezone.utc), "read")
        with patch.object(self.s, "prefilter", return_value=scope), patch.object(self.s, "hydrate", side_effect=n.ContentRefused()), \
                patch.object(fa, "deny_request", return_value={}) as denial:
            with TestClient(n.application(self.s)) as client:
                neighbourhood = self.post(client, self.body())
                get = client.post("/knowledge/get", headers={"authorization": "Bearer secret"},
                                  content=self.body(depth=None, limitBytes=3))
        self.assertEqual((neighbourhood.status_code, neighbourhood.content), (200, REFUSED))
        self.assertEqual((get.status_code, get.content), (200, REFUSED))
        self.assertEqual([c.args[5] for c in denial.call_args_list], ["get", "get"])
        self.assertEqual([c.args[6] for c in denial.call_args_list], ["content_refused", "content_refused"])

    def test_the_page_reaches_finalize_as_a_get_attempt_without_narrowing(self):
        scope = PrefilterScope(DEP, "A", (COMP, OTHER), 1, 1, 1, 1, datetime.now(timezone.utc), "read")
        start, near = head(START), head(NEAR, OTHER)
        captured = []

        @contextmanager
        def transaction(connection):
            yield object()

        def final(c, d, chain, attempt, prepared, **kw):
            captured.append((attempt, prepared))
            raise fa.AuditedDenied("content_refused", attempt.decision_id)
        with patch.object(self.s, "prefilter", return_value=scope), patch.object(self.s, "hydrate", return_value=(start, b"data")), \
                patch.object(n, "_transaction", transaction), \
                patch.object(nb, "walk", return_value=([(NEAR, 1, True, False)], [{"kind": "task", "id": COMP, "revision": OTHER}])), \
                patch.object(fa, "_head", return_value=near), patch.object(fa, "finalize", side_effect=final),                 patch.object(owner_only, "hidden_compartments", return_value=frozenset()):
            owner = n.RequestOwner(self.s, "get", self.body(), False, "neighbourhood")
            failure = owner.run()
        self.assertEqual((failure.status, failure.body), (200, REFUSED))
        attempt, prepared = captured[0]
        self.assertEqual((attempt.tool, attempt.compartments, attempt.query_hash), ("get", (), None))
        self.assertEqual(attempt.request_hash, enc.neighbourhood_fingerprint(DEP, owner.assertion, n.filter_hash({"version": 2, "kinds": ["docs"]}),
                                                                             reference=START, compartment=COMP, depth=2))
        self.assertEqual(prepared.outcome, "neighbourhood")
        self.assertEqual([h.reference for h in prepared.heads], [START, NEAR])
        answer = json.loads(prepared.body)
        self.assertEqual(answer["status"], "neighbourhood")
        self.assertEqual([x["ref"] for x in answer["nodes"]], [NEAR])
        self.assertEqual(answer["start"]["references"], [{"kind": "task", "id": COMP, "revision": OTHER}])
        self.assertFalse(answer["truncated"])
        self.assertNotIn("count", prepared.body.decode())

    def test_a_store_without_the_neighbourhood_function_answers_unavailable(self):
        # Capability mode before proposal 0020 is registered: the walk's function is missing, so the read is a 503 and
        # its denial is audited as store_unavailable; nothing is released.
        scope = PrefilterScope(DEP, "A", (COMP,), 1, 1, 1, 1, datetime.now(timezone.utc), "read")

        @contextmanager
        def transaction(connection):
            yield object()
        with patch.object(self.s, "prefilter", return_value=scope), patch.object(self.s, "hydrate", return_value=(head(START), b"data")),                 patch.object(n, "_transaction", transaction), patch.object(nb, "walk", side_effect=RuntimeError("undefined function")),                 patch.object(fa, "deny_request", return_value={}) as denial, patch.object(fa, "finalize", side_effect=AssertionError("released")):
            failure = n.RequestOwner(self.s, "get", self.body(), False, "neighbourhood").run()
        self.assertEqual((failure.status, failure.body), (503, b'{"error":"unavailable"}'))
        self.assertEqual(denial.call_args.args[6], "store_unavailable")

    def test_a_non_note_start_is_refused_before_the_walk(self):
        scope = PrefilterScope(DEP, "A", (COMP,), 1, 1, 1, 1, datetime.now(timezone.utc), "read")
        document = enc.Head("doc/x", COMP, 1, H, 4, "t", "l", "docs", "relaybrain:note-note")
        with patch.object(self.s, "prefilter", return_value=scope), patch.object(self.s, "hydrate", return_value=(document, b"data")), \
                patch.object(nb, "walk", side_effect=AssertionError("walked")), patch.object(fa, "deny_request", return_value={}):
            failure = n.RequestOwner(self.s, "get", self.body(ref="doc/x"), False, "neighbourhood").run()
        self.assertEqual((failure.status, failure.body), (200, REFUSED))


if __name__ == "__main__":
    unittest.main()
