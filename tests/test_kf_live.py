"""Live Knowledge Fabric broker, READ-ONLY: one broker search and one Service get. Counts and hashes only.

Runs only when RB_TEST_KF_BROKER (broker base URL) and RB_TEST_KF_CREDENTIAL_FILE (path to a read-only
broker credential, mounted read-only) are both set; otherwise skipped. The credential value is never
printed. The identity map is EMPTY here, so every users/* note fails closed and only shared, projects
and sources notes can appear: no private note content enters this process's output.
"""
import base64, hashlib, json, os, pathlib, secrets, tempfile, time, unittest
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from relaybrain.control import Control
from relaybrain.security import Guardian
from relaybrain.service import Service
from relaybrain.drivers.fabric import KnowledgeFabricDriver, CATEGORIES, ref_path

BROKER = os.environ.get("RB_TEST_KF_BROKER")
CREDENTIAL = os.environ.get("RB_TEST_KF_CREDENTIAL_FILE")
QUERY = os.environ.get("RB_TEST_KF_QUERY", "RelayHall canonical decision")  # chosen to reach a shared canonical note
ACCOUNT = "00000000-0000-4000-8000-0000000000aa"  # synthetic, deliberately unmapped


@unittest.skipUnless(BROKER and CREDENTIAL, "live Knowledge Fabric broker only (read-only)")
class LiveBrokerTests(unittest.TestCase):
    def test_one_search_and_one_shared_canonical_get(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = Control(pathlib.Path(tmp) / "control.db")
            control.bind("live-sub", ACCOUNT, "live-test")
            control.ensure("live-synthetic", "personal", ACCOUNT, "Live synthetic", "live-test", owner=ACCOUNT)
            driver = KnowledgeFabricDriver.from_config(control, "live-synthetic", {
                "broker_url": BROKER, "credential_file": CREDENTIAL, "identity_map": []})
            calls = []
            real = driver._transport

            def counted(method, target, body, timeout):
                calls.append("search" if target == "/v0/search" else "note")
                return real(method, target, body, timeout)
            driver._transport = counted
            key = Ed25519PrivateKey.generate()
            guardian = Guardian(control, {"live": key.public_key()}, "live-core", "live-source", secrets.token_hex(16))
            service = Service(guardian, tmp, [driver], ["relaybrain:note", *CATEGORIES])

            def assertion():
                now = int(time.time())
                return jwt.encode({"iss": "live-core", "aud": "live-source", "act": "relayhall-core", "sub": "live-sub", "grp": [],
                                   "iat": now, "nbf": now - 10, "exp": now + 30, "jti": secrets.token_hex(12)},
                                  key, algorithm="EdDSA", headers={"kid": "live", "typ": "rh-knowledge-assertion+jwt"})

            def search():
                return service.search({"protocol_version": 2, "q": QUERY, "limit": 10, "assertion": assertion(),
                                       "filter": {"version": 2, "kinds": ["docs"]}})
            started = time.monotonic()
            try:
                first = search()
            except Exception as error:  # KF as the only store: a missed deadline is Unavailable (503)
                first = {"error": type(error).__name__}
            first_seconds = time.monotonic() - started
            body = first
            if first.get("retrieval") != {"status": "complete", "reasons": []}:
                self.assertTrue(driver.wait_idle(60), "broker search did not settle")
                body = search()
            self.assertEqual(calls.count("search"), 1, "exactly one broker search")
            results = body["results"]
            by_category = {}
            for row in results:
                by_category[row["category"]] = by_category.get(row["category"], 0) + 1
                path = ref_path(row["ref"])
                self.assertIsNotNone(path)
                self.assertFalse(path.startswith("knowledge/users/"))
                self.assertFalse(path.rsplit("/", 1)[-1].startswith(("moc-", "hub-")))
            self.assertTrue(results, "live search returned no authorized results")
            self.assertLessEqual(set(by_category), {"kf:shared", "kf:project", "kf:source", "kf:public"})
            print("kf-live search:", json.dumps({"first_call": first.get("retrieval", first), "first_seconds": round(first_seconds, 3),
                                                 "results": len(results), "by_category": by_category,
                                                 "retrieval": body["retrieval"], "broker_searches": calls.count("search")}))
            shared = [row for row in results if row["category"] == "kf:shared"]
            canonical = [row for row in shared if ref_path(row["ref"]).startswith("knowledge/shared/canonical/")]
            pick = (canonical or shared or [None])[0]
            self.assertIsNotNone(pick, "no shared note among results")
            request = {"protocol_version": 2, "ref": pick["ref"], "compartment_id": pick["compartment"]["id"],
                       "filter": {"version": 2, "kinds": ["docs"]}, "limitBytes": 262144}
            got = service.get({**request, "assertion": assertion()})
            self.assertEqual(got["status"], "content")
            data, window = base64.b64decode(got["content_base64"]), got
            while window["truncated"]:
                window = service.get({**request, "assertion": assertion(), "continueFrom": len(data), "contentHash": got["sha256"]})
                self.assertEqual(window["status"], "content")
                data += base64.b64decode(window["content_base64"])
            self.assertEqual(len(data), got["totalBytes"])
            self.assertEqual(hashlib.sha256(data).hexdigest(), got["sha256"])
            print("kf-live get:", json.dumps({"canonical": bool(canonical), "category": got["category"], "sha256": got["sha256"],
                                              "totalBytes": got["totalBytes"], "sha256_of_served_bytes_matches": True}))
            driver.close()


if __name__ == "__main__":
    unittest.main()
