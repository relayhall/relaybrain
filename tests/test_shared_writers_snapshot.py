"""Card 549cc51f (owner rulings E298, E299, E310): the shared-area writer list in the signed lifecycle snapshot.

The RelayHall core governs the organisation-wide shared area's writer list and delivers it as the optional
top-level `shared_writers` element of the lifecycle snapshot: [{"scope": "organisation", "accounts": [<id>...]}].
RelayBrain validates it strictly (a malformed element denies the WHOLE snapshot, reads included, F3), keeps it in
rows reset on every applied generation (F4), and decides W(account) from it. Transition release: when the applied
snapshot carries the element it decides and governor.shared_notes.accounts is ignored; without the element the
config list decides exactly as before; a malformed element never falls back. Preview and commit re-resolve, so a
removal takes effect at the next verb after the next applied snapshot (F2). Synthetic identities only.
"""
import base64, json, logging, pathlib, time, unittest
import jwt
from support.governor_fixture import GovernorWorld, ABSENT, A, B, C, ISSUER, AUDIENCE, SHARED
from relaybrain.control import ORGANISATION_SCOPE
from relaybrain.drivers.fabric import note_ref
from relaybrain.lifecycle import SHARED_WRITER_SCOPES, verify_shared_writers, verify_snapshot
from relaybrain.refresh import LifecycleRefresh

ORG = "organisation"
UNKNOWN = "00000000-0000-4000-8000-0000000000ff"       # in no snapshot's accounts array (synthetic)
OTHER = "f0e1d2c3-0000-4000-8000-000000000001"         # a fourth synthetic account, distinct 8-character prefix
REFUSED = {"protocol_version": 1, "status": "refused", "code": "target_not_writable"}


def element(*accounts):
    return [{"scope": ORG, "accounts": list(accounts)}]


def accounts(inactive=(), extra=()):
    rows = [{"id": a, "assertion_sub": "sub-" + n, "label": "Account " + n, "active": a not in inactive}
            for a, n in ((A, "A"), (B, "B"), (C, "C"))]
    return rows + [{"id": a, "assertion_sub": "sub-" + a[:8], "label": "Account " + a[:8], "active": True} for a in extra]


# Each malformed element denies the snapshot; the second value is the snapshot's accounts array.
MALFORMED = [
    ("wrong scope", [{"scope": "group:00000000-0000-4000-8000-000000000105", "accounts": [A]}], None),
    ("non-string scope", [{"scope": 1, "accounts": [A]}], None),
    ("not a list", {"scope": ORG, "accounts": [A]}, None),
    ("null", None, None),
    ("item not an object", [ORG], None),
    ("extra key", [{"scope": ORG, "accounts": [A], "expires_at": None}], None),
    ("missing accounts", [{"scope": ORG}], None),
    ("accounts not a list", [{"scope": ORG, "accounts": A}], None),
    ("non-string id", [{"scope": ORG, "accounts": [1]}], None),
    ("unknown id", element(A, UNKNOWN), None),
    ("inactive id", element(A, C), accounts(inactive=(C,))),
    ("duplicate id", element(A, A), None),
    ("duplicate scope", element(A) + element(B), None),
]


class SnapshotWorld(GovernorWorld):
    """The Governor world; `config_writers` is governor.shared_notes.accounts (None = no block)."""
    config_writers = None

    def make_governor(self, **settings):
        if self.config_writers is not None:
            settings.setdefault("shared_notes", {"accounts": list(self.config_writers)})
        return super().make_governor(**settings)

    def shared(self):
        return {"kind": "compartment", "id": self.base_cid("shared")}

    def refused_without_kf(self, sub):
        before = len(self.relay_calls())
        self.assertEqual(self.propose(status=403, sub=sub, target=self.shared()), REFUSED, sub)
        self.assertEqual(len(self.relay_calls()), before, "the broker must not be called")
        last = self.events()[-1]
        self.assertEqual((last["phase"], last["decision"], last["reason"]), ("decision", "deny", "target_not_writable"))

    def writes(self, sub):
        prop = self.propose(sub=sub, target=self.shared())
        self.preview(prop["proposal_id"], sub=sub)
        done = self.commit(prop, sub=sub)
        self.assertEqual((done["status"], done["compartment"]["id"]), ("committed", self.base_cid("shared")))
        return done

    def rows(self):
        with self.c.connect() as db:
            return (sorted(db.execute("SELECT scope,account FROM shared_writers").fetchall()),
                    db.execute("SELECT name,generation FROM snapshot_elements").fetchall())

    def denied(self):
        with self.c.connect() as db:
            return db.execute("SELECT denied FROM lifecycle").fetchone()[0]


class SnapshotDecides(SnapshotWorld, unittest.TestCase):
    def test_a_listed_account_writes_the_shared_area(self):
        self.snapshot(shared_writers=element(A))
        done = self.writes("sub-A")
        got = self.get(done["ref"], self.base_cid("shared"))
        self.assertEqual(got["status"], "content")
        last = self.events()[-1]
        self.assertEqual((last["phase"], last["account"]), ("write-commit", A))

    def test_an_unlisted_account_is_target_not_writable(self):
        self.snapshot(shared_writers=element(A))
        for sub in ("sub-B", "sub-C"):
            self.refused_without_kf(sub)


class Precedence(SnapshotWorld, unittest.TestCase):
    config_writers = (A,)

    def test_the_element_decides_and_config_is_ignored(self):
        self.snapshot(shared_writers=element(B))
        self.refused_without_kf("sub-A")            # listed only in the config: ignored while the element exists
        self.writes("sub-B")

    def test_without_the_element_config_decides_exactly_as_today(self):
        self.snapshot(shared_writers=ABSENT)
        self.assertEqual(self.rows(), ([], []))
        self.writes("sub-A")
        self.refused_without_kf("sub-B")

    def test_an_empty_list_means_nobody_writes(self):
        for empty in ([], element()):              # both say "nobody"; the config list (A) is ignored
            with self.subTest(element=empty):
                self.snapshot(shared_writers=empty)
                self.assertEqual(self.rows(), ([], [("shared_writers", self.generation)]))
                for sub in ("sub-A", "sub-B"):
                    self.refused_without_kf(sub)

    def test_a_malformed_element_never_falls_back_to_config(self):
        self.snapshot(shared_writers=element(A, UNKNOWN), expect=False)
        r = self.propose(status=503, target=self.shared())
        self.assertEqual(r["code"], "unavailable")
        self.assertEqual(self.events()[-1]["reason"], "snapshot_refused")
        self.assertFalse(self.relay_calls())


class NeitherSource(SnapshotWorld, unittest.TestCase):
    def test_neither_element_nor_config_means_nobody_writes(self):
        self.snapshot(shared_writers=ABSENT)
        for sub in ("sub-A", "sub-B", "sub-C"):
            self.refused_without_kf(sub)


class Malformed(SnapshotWorld, unittest.TestCase):
    config_writers = (A,)      # a fallback would let A write: none may happen

    def test_each_malformed_element_denies_the_snapshot_reads_included(self):
        shared = self.base_cid("shared")
        self.assertEqual(self.get(note_ref(SHARED), shared)["status"], "content")     # readable before
        for name, bad, rows in MALFORMED:
            with self.subTest(name):
                self.snapshot(shared_writers=bad, accounts=rows, expect=False)
                self.assertEqual(self.denied(), 1)
                for target in (self.shared(), ...):        # the shared area, then no target (= personal)
                    r = self.propose(status=503, target=target)
                    self.assertEqual(r["code"], "unavailable")
                    self.assertEqual(self.events()[-1]["reason"], "snapshot_refused")
                self.assertEqual(self.get(note_ref(SHARED), shared),
                                 {"protocol_version": 2, "status": "refused", "code": "refused"})
                self.assertEqual(self.get(note_ref(SHARED), shared, sub="sub-B")["status"], "refused")
                self.assertFalse(self.relay_calls())
                self.snapshot(shared_writers=ABSENT)                                 # a good generation restores
                self.assertEqual(self.denied(), 0)
                self.assertEqual(self.get(note_ref(SHARED), shared)["status"], "content")

    def test_an_unsupported_scope_carries_its_own_code(self):
        self.assertEqual(SHARED_WRITER_SCOPES, (ORGANISATION_SCOPE,))
        self.assertEqual(ORGANISATION_SCOPE, ORG)
        rows = {r["id"]: r for r in accounts()}
        with self.assertRaisesRegex(ValueError, "^shared_writers_scope_unsupported$"):
            verify_shared_writers([{"scope": "group:g", "accounts": [A]}], rows)
        raw = self.signed(shared_writers=[{"scope": "group:g", "accounts": [A]}])
        with self.assertRaisesRegex(ValueError, "^shared_writers_scope_unsupported$"):
            verify_snapshot(raw, {"lc": self.lkey.public_key()}, ISSUER, AUDIENCE, "v1")
        for name, bad, rows_ in MALFORMED:
            if name == "wrong scope":
                continue
            with self.subTest(name), self.assertRaisesRegex(ValueError, "^shared_writers_malformed$"):
                verify_snapshot(self.signed(shared_writers=bad, rows=rows_), {"lc": self.lkey.public_key()},
                                ISSUER, AUDIENCE, "v1")

    def test_a_malformed_element_fails_the_refresh_readiness(self):
        raw = self.snapshot(shared_writers=element(UNKNOWN), expect=False)
        path = self.root / "snapshot.jwt"
        path.write_bytes(raw)
        self.assertIs(self.lc.apply_file(path), False)
        refresh = LifecycleRefresh(self.lc, path, True, interval=0.05)
        refresh.start()
        try:
            deadline = time.monotonic() + 5
            while refresh.health().get("ready") and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(refresh.health(), {"ready": False, "reason": "lifecycle_refresh_failed"})
        finally:
            refresh.stop()

    def signed(self, shared_writers=ABSENT, rows=None):
        now = int(time.time())
        data = {"schema_version": 1, "iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + 60,
                "generation": self.generation + 1, "complete": True, "source_config_version": "v1", "actor_ref": "fixture",
                "accounts": rows or accounts(), "groups": [], "projects": [], "personal_consents": []}
        if shared_writers is not ABSENT:
            data["shared_writers"] = shared_writers
        return jwt.encode(data, self.lkey, algorithm="EdDSA",
                          headers={"kid": "lc", "typ": "rb-lifecycle-snapshot+jwt"}).encode()

    def test_a_valid_or_absent_element_verifies(self):
        key = {"lc": self.lkey.public_key()}
        for value, expected in ((ABSENT, None), ([], {}), (element(), {ORG: frozenset()}),
                                (element(A, B), {ORG: frozenset({A, B})})):
            with self.subTest(value=value if value is not ABSENT else "absent"):
                payload, _digest = verify_snapshot(self.signed(shared_writers=value), key, ISSUER, AUDIENCE, "v1")
                self.assertEqual("shared_writers" in payload, value is not ABSENT)
                if value is not ABSENT:
                    self.assertEqual(verify_shared_writers(payload["shared_writers"], {r["id"]: r for r in accounts()}),
                                     expected)


class Stale(SnapshotWorld, unittest.TestCase):
    def test_a_stale_snapshot_refuses_as_today(self):
        self.snapshot(shared_writers=element(A))
        with self.c.connect() as db:
            db.execute("UPDATE lifecycle SET expiry=?", (int(time.time()) - 11,))
        r = self.propose(status=503, target=self.shared())
        self.assertEqual(r["code"], "unavailable")
        self.assertEqual(self.events()[-1]["reason"], "snapshot_refused")
        self.assertEqual(self.get(note_ref(SHARED), self.base_cid("shared"))["status"], "refused")
        self.assertFalse(self.relay_calls())


class Generations(SnapshotWorld, unittest.TestCase):
    def test_a_new_generation_resets_the_previous_rows(self):
        self.snapshot(shared_writers=element(A))
        self.assertEqual(self.rows(), ([(ORG, A)], [("shared_writers", self.generation)]))
        self.writes("sub-A")
        self.refused_without_kf("sub-B")
        self.snapshot(shared_writers=element(B))
        self.assertEqual(self.rows(), ([(ORG, B)], [("shared_writers", self.generation)]))
        self.refused_without_kf("sub-A")
        self.writes("sub-B")
        self.snapshot(shared_writers=ABSENT)
        self.assertEqual(self.rows(), ([], []))
        for sub in ("sub-A", "sub-B"):              # no config block: nobody
            self.refused_without_kf(sub)

    def test_the_same_generation_replay_keeps_the_rows(self):
        raw = self.snapshot(shared_writers=element(A))
        before = self.rows()
        self.assertIs(self.lc.apply(raw), True)
        self.assertEqual(self.rows(), before)
        self.writes("sub-A")

    def test_rows_another_generation_left_are_never_honoured(self):
        # An older build applies later generations without resetting the rows; the marker still names the
        # generation that carried them, so they do not decide (the config fallback does: here, nobody).
        self.snapshot(shared_writers=element(A))
        with self.c.connect() as db:
            db.execute("UPDATE snapshot_elements SET generation=generation-1")
        self.refused_without_kf("sub-A")


class Removal(SnapshotWorld, unittest.TestCase):
    def test_removal_takes_effect_at_the_next_verb(self):
        self.snapshot(shared_writers=element(A))
        prop = self.propose(target=self.shared())
        self.snapshot(shared_writers=element(B))                 # the next applied generation drops A
        self.assertEqual(self.preview(prop["proposal_id"], status=403), REFUSED)
        self.assertEqual(self.commit(prop, status=403), REFUSED)
        self.assertFalse(self.relay_calls("/v1/write/commit"))
        self.assertEqual(self.events()[-1]["reason"], "target_not_writable")


class WritersLine(SnapshotWorld, unittest.TestCase):
    config_writers = (A,)

    def test_the_writers_line_names_the_list_that_decided(self):
        self.snapshot(shared_writers=ABSENT)
        line = "RelayBrain Governor (one Knowledge Fabric credential) on behalf of the approved shared-area list ({})"
        self.assertEqual(self.propose(target=self.shared())["audience"]["writers"], line.format(f"1 account: {A[:8]}…"))
        self.snapshot(accounts=accounts(extra=(OTHER,)), shared_writers=element(A, OTHER))
        aud = self.propose(target=self.shared())["audience"]
        listed = f"2 accounts: {A[:8]}…, {OTHER[:8]}…"
        self.assertEqual(aud["writers"], line.format(listed))
        self.assertTrue(aud["statement"].endswith(f"({listed})"))
        self.assertNotIn(OTHER, json.dumps(aud))

    def test_a_list_change_rewords_an_open_preview_but_keeps_its_digest(self):
        self.snapshot(accounts=accounts(extra=(OTHER,)), shared_writers=element(A))
        prop = self.propose(target=self.shared())
        self.assertIn("(1 account: ", prop["audience"]["writers"])
        self.snapshot(accounts=accounts(extra=(OTHER,)), shared_writers=element(A, OTHER))
        again = self.preview(prop["proposal_id"])
        self.assertIn("(2 accounts: ", again["audience"]["writers"])
        self.assertEqual(again["preview_digest"], prop["preview_digest"])
        self.assertEqual(base64.b64decode(again["content_base64"]), base64.b64decode(prop["content_base64"]))
        self.assertEqual(self.commit(again)["status"], "committed")


class SourceLog(SnapshotWorld, unittest.TestCase):
    config_writers = (A,)

    def test_one_line_per_generation_names_the_source(self):
        with self.assertLogs("relaybrain.governor", level="WARNING") as logs:
            self.snapshot(shared_writers=element(B))
            first = self.generation
            self.propose()                                          # two verbs in one generation: one line
            self.refused_without_kf("sub-A")
            self.snapshot(shared_writers=ABSENT)
            self.propose()
            self.propose()
        self.assertEqual(logs.output, [
            f"WARNING:relaybrain.governor:governor shared-area writers decided by snapshot (lifecycle generation {first}, 1 account(s))",
            f"WARNING:relaybrain.governor:governor shared-area writers decided by config (lifecycle generation {first + 1}, 1 account(s))",
        ])
        for line in logs.output:
            for ident in (A, B, C, A[:8]):
                self.assertNotIn(ident, line)


if __name__ == "__main__":
    unittest.main()
