"""Owner ruling E1439 (1): imported private Fabric objects stay owner-only natively (foundation/postgres/owner_only.py).

Unit level, against a recording cursor: which refs and compartments the helper asks about (never an owned one), the
capability-mode and direct-mode statements, chunking at the store function's bound, presence (nothing hidden when the
store cannot answer), and the importer's precondition (it writes nothing while the native read path cannot apply the
rule; a dry run still runs). The live proofs on PostgreSQL are tests/test_import_owner_only_live.py and
tests/test_vault_actb_live.py.
"""
import os
import shutil
import tempfile
import unittest
import uuid

from relaybrain import vault_import
from relaybrain.foundation.postgres import owner_only
from test_vault_import import World

DEP = "11111111-1111-4111-8111-111111111111"
CHAIN = "22222222-2222-4222-8222-222222222222"
A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"      # a personal compartment holding imported objects
B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"      # the caller's own personal compartment
N1, N2, D1 = "note/" + "1" * 32, "note/" + "2" * 32, "doc/" + "3" * 32


class Cursor:
    """Answers the presence probe with `present`, and the owner-only statements from `covered` {ref: compartment}."""

    def __init__(self, covered=None, present=True, hidden_compartments=(), mapped=False):
        self.covered = dict(covered or {})
        self.present = present
        self.mapped = mapped
        self.hidden_compartments = set(hidden_compartments)
        self.calls = []
        self._rows = []

    def execute(self, sql, params=None):
        self.calls.append((sql, params))
        if sql in (owner_only.CAP_PRESENT_SQL, owner_only.DIRECT_PRESENT_SQL):
            want = 2 if sql == owner_only.CAP_PRESENT_SQL else 1
            self._rows = [{"n": want if self.present else 0, "m": 1 if self.mapped else 0}]
        elif sql == owner_only.REFS_CAP_SQL:
            self._rows = [{"ref": r, "compartment_id": self.covered[r]} for r in params[2] if r in self.covered]
        elif sql == owner_only.REFS_DIRECT_SQL:
            self._rows = [{"ref": r, "compartment_id": self.covered[r]} for r in params[0] if r in self.covered]
        elif sql == owner_only.COMPARTMENTS_CAP_SQL:
            self._rows = [{"compartment_id": c} for c in params[2] if c in self.hidden_compartments]
        elif sql == owner_only.COMPARTMENTS_DIRECT_SQL:
            self._rows = [{"compartment_id": c} for c in params[1] if c in self.hidden_compartments]
        else:
            raise AssertionError(sql)
        return self

    def fetchall(self):
        return list(self._rows)


class Scope:
    def __init__(self, compartments, owned):
        self.compartment_ids = frozenset(compartments)
        self.owned_compartment_ids = frozenset(owned)


class Head:
    def __init__(self, reference, compartment):
        self.reference, self.compartment = reference, compartment


class OwnerOnlyHelperTests(unittest.TestCase):
    def test_an_imported_object_of_another_personal_compartment_is_hidden_in_both_modes(self):
        for chain in (CHAIN, None):
            cur = Cursor({N1: A, D1: A})
            hidden = owner_only.hidden_refs(cur, DEP, chain, ((N1, A), (N2, A), (D1 + ".text", A)), frozenset((B,)))
            self.assertEqual(hidden, {N1}, chain)
            cur = Cursor({N1: A, D1 + ".text": A})
            self.assertEqual(owner_only.hidden_refs(cur, DEP, chain, ((D1 + ".text", A),), ()), {D1 + ".text"})

    def test_the_owner_reads_its_own_and_is_never_asked_about(self):
        cur = Cursor({N1: A})
        self.assertEqual(owner_only.hidden_refs(cur, DEP, CHAIN, ((N1, A),), frozenset((A,))), frozenset())
        self.assertEqual(cur.calls, [])                       # nothing to ask: every item sits in an owned compartment

    def test_an_object_the_store_returns_in_an_owned_compartment_is_not_hidden(self):
        cur = Cursor({N1: B})                                  # the caller passed no compartment (edges): the store's wins
        self.assertEqual(owner_only.hidden_refs(cur, DEP, CHAIN, ((N1, None),), frozenset((B,))), frozenset())

    def test_capability_mode_calls_the_bound_store_function(self):
        cur = Cursor({N1: A})
        owner_only.hidden_refs(cur, DEP, CHAIN, ((N1, A),), ())
        self.assertEqual([c[0] for c in cur.calls], [owner_only.CAP_PRESENT_SQL, owner_only.REFS_CAP_SQL])
        self.assertEqual(cur.calls[1][1], (DEP, CHAIN, [N1]))
        self.assertIn("rb_import.owner_only_refs(", owner_only.REFS_CAP_SQL)

    def test_refs_of_another_shape_are_never_sent(self):
        cur = Cursor({N1: A})
        self.assertEqual(owner_only.hidden_refs(cur, DEP, CHAIN, (("kf:knowledge/x.md", A), (None, A)), ()),
                         frozenset())
        self.assertEqual(cur.calls, [])

    def test_large_inputs_are_chunked_at_the_function_bound(self):
        refs = ["note/%032x" % i for i in range(owner_only.MAX_ITEMS * 2 + 5)]
        cur = Cursor({refs[0]: A, refs[-1]: A})
        hidden = owner_only.hidden_refs(cur, DEP, CHAIN, ((r, A) for r in refs), ())
        self.assertEqual(hidden, {refs[0], refs[-1]})
        sizes = [len(p[2]) for s, p in cur.calls if s == owner_only.REFS_CAP_SQL]
        self.assertEqual(sizes, [owner_only.MAX_ITEMS, owner_only.MAX_ITEMS, 5])

    def test_absent_store_functions_hide_nothing(self):
        cur = Cursor({N1: A}, present=False)
        self.assertEqual(owner_only.hidden_refs(cur, DEP, CHAIN, ((N1, A),), ()), frozenset())
        self.assertEqual(owner_only.hidden_compartments(Cursor(present=False, hidden_compartments={A}), DEP, CHAIN,
                                                        (A,), ()), frozenset())

    def test_a_provisioned_import_map_without_the_rule_fails_closed(self):
        for call in (lambda c: owner_only.hidden_refs(c, DEP, CHAIN, ((N1, A),), ()),
                     lambda c: owner_only.hidden_compartments(c, DEP, CHAIN, (A,), ())):
            with self.assertRaises(owner_only.StoreUnavailable):
                call(Cursor({N1: A}, present=False, mapped=True, hidden_compartments={A}))
        self.assertIn("mapped_ref", owner_only.CAP_PRESENT_SQL)

    def test_hidden_compartments_never_include_an_owned_one(self):
        for chain in (CHAIN, None):
            cur = Cursor(hidden_compartments={A, B})
            self.assertEqual(owner_only.hidden_compartments(cur, DEP, chain, (A, B, uuid.UUID(A)), (B,)), {A}, chain)

    def test_is_hidden_uses_the_scope_owned_compartments(self):
        head = Head(N1, A)
        self.assertTrue(owner_only.is_hidden(Cursor({N1: A}), DEP, CHAIN, head, Scope((A, B), (B,))))
        self.assertFalse(owner_only.is_hidden(Cursor({N1: A}), DEP, CHAIN, head, Scope((A,), (A,))))
        self.assertFalse(owner_only.is_hidden(Cursor({}), DEP, CHAIN, Head(N2, A), Scope((A, B), (B,))))

    def test_owned_of_reads_either_scope_shape(self):
        self.assertEqual(owner_only.owned_of(Scope((A,), (uuid.UUID(A),))), {A})

        class Other:
            owned = (B,)
        self.assertEqual(owner_only.owned_of(Other()), {B})


class ImporterPreconditionTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.addCleanup(self.w.close)

    def test_the_importer_refuses_to_write_while_the_read_path_cannot_apply_the_rule(self):
        self.w.store.guard_ready = False
        with self.assertRaises(vault_import.ImportRefused) as caught:
            self.w.run()
        self.assertIn("owner-only", str(caught.exception))
        self.assertEqual((self.w.store.writes, self.w.store.map), (0, {}))

    def test_a_dry_run_does_not_need_the_rule(self):
        self.w.store.guard_ready = False
        self.w.run(dry_run=True)
        self.assertEqual(self.w.store.writes, 0)

    def test_the_pg_store_answers_false_when_it_cannot_ask(self):
        cas = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, cas, True)

        def refuse(_conninfo):
            raise OSError("no store")
        store = vault_import.PgStore(str(uuid.uuid4()), os.path.join(cas, "missing-conninfo"), cas, connect=refuse)
        self.assertFalse(store.read_guard_ready())


if __name__ == "__main__":
    unittest.main()
