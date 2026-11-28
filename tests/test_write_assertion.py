"""RB-11 C.3: the write assertion verifier, as a pure function (no ledger, no HTTP)."""
import secrets, time, unittest
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from relaybrain.security import (_verify_assertion, _verify_write_assertion, AssertionRefused, WRITE_TYP, WRITE_OPS)

ISS, AUD = "synthetic-core", "synthetic-source"
TSK, PRJ = "00000000-0000-4000-8000-0000000000f1", "00000000-0000-4000-8000-000000000101"


class WriteAssertionTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.keys = {"k1": self.key.public_key()}

    def token(self, typ=WRITE_TYP, kid="k1", **changes):
        now = int(time.time())
        claims = {"iss": ISS, "aud": AUD, "act": "relayhall-core", "sub": "pairwise-sub", "grp": [], "iat": now,
                  "nbf": now - 10, "exp": now + 30, "jti": secrets.token_urlsafe(18), "op": "propose", **changes}
        claims = {k: v for k, v in claims.items() if v is not ...}
        return jwt.encode(claims, self.key, algorithm="EdDSA", headers={"kid": kid, "typ": typ})

    def ok(self, token, op="propose"):
        return _verify_write_assertion(token, self.keys, ISS, AUD, op)

    def refused(self, token, op="propose"):
        with self.assertRaises(AssertionRefused):
            self.ok(token, op)

    def test_accepts_the_three_verbs_with_and_without_task_context(self):
        for op in WRITE_OPS:
            self.assertEqual(self.ok(self.token(op=op), op)["op"], op)
            claims = self.ok(self.token(op=op, tsk=TSK, prj=PRJ), op)
            self.assertEqual((claims["tsk"], claims["prj"]), (TSK, PRJ))

    def test_typ_is_the_write_typ_only(self):
        self.refused(self.token(typ="rh-knowledge-assertion+jwt"))
        self.refused(self.token(typ="JWT"))

    def test_op_must_equal_the_endpoint_verb(self):
        self.refused(self.token(op="preview"), "propose")
        self.refused(self.token(op=...), "propose")
        self.refused(self.token(op="delete"), "delete")

    def test_tsk_and_prj_both_or_neither_lowercase_uuid(self):
        for changes in ({"tsk": TSK}, {"prj": PRJ}, {"tsk": TSK, "prj": None}, {"tsk": None, "prj": None},
                        {"tsk": TSK.upper(), "prj": PRJ}, {"tsk": "task-1", "prj": PRJ}, {"tsk": 7, "prj": PRJ}):
            self.refused(self.token(**changes))

    def test_jti_bounds(self):
        self.refused(self.token(jti=""))
        self.refused(self.token(jti="j" * 257))
        self.refused(self.token(jti=12345))
        self.ok(self.token(jti="j" * 256))

    def test_every_read_check_still_applies(self):
        now = int(time.time())
        for token in (self.token(kid="other"), self.token(act="x"), self.token(sub=""), self.token(grp="g"),
                      self.token(exp=now + 61), self.token(nbf=now), self.token(iss="other"), self.token(aud="other"),
                      self.token(iat=now - 200, nbf=now - 210, exp=now - 150)):
            self.refused(token)

    def test_a_write_assertion_never_passes_the_read_verifier(self):
        with self.assertRaises(AssertionRefused):
            _verify_assertion(self.token(), self.keys, ISS, AUD)

    def test_via_claim_optional_string(self):
        for via in ("session", "connector", "agent", "custom"):
            self.assertEqual(self.ok(self.token(via=via))["via"], via)
        for bad in (None, 123, ["session"], {"via": "session"}):
            self.refused(self.token(via=bad))


if __name__ == "__main__":
    unittest.main()
