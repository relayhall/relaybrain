"""Act B item N1 (design 4.3, 4.6): the alias get for old `kf:` refs, unit level.

import_alias.lookup against a recording cursor (the SQL it runs per mode, fail-closed answers), and the native Source's
get candidate with its store and hydration stubbed: the alias engages only for a `kf:` ref no driver serves, checks
the pinned filter against the map row's category, reads the native object through its own native read (no category
narrowing there), states the old category, refuses a head of the wrong kind, and narrows the final re-check on the
native head's category. The live, served proof is tests/test_import_alias_live.py.
"""
import contextlib
import unittest
from types import SimpleNamespace

from relaybrain.foundation.postgres import final_access as fa
from relaybrain.foundation.postgres import import_alias
from relaybrain.foundation.postgres import native
from relaybrain.foundation.postgres.protocols import VerifiedClaims

DEP = "11111111-1111-4111-8111-111111111111"
CHAIN = "22222222-2222-4222-8222-222222222222"
NOTE = "note/" + "a" * 32
DOC = "doc/" + "b" * 32
KF = "kf:knowledge/shared/alpha.md"


class Cursor:
    def __init__(self, present=True, rows=()):
        self.present, self.rows, self.calls = present, list(rows), []
        self._next = []

    def execute(self, sql, params=None):
        self.calls.append((sql, params))
        self._next = [{"present": self.present}] if "AS present" in sql else list(self.rows)
        return self

    def fetchall(self):
        return self._next


class LookupTests(unittest.TestCase):
    def row(self, ref=NOTE, kind="note", category="kf:shared"):
        return {"note_ref": ref, "target_kind": kind, "kf_category": category}

    def test_capability_mode_reads_the_bound_definer(self):
        cur = Cursor(rows=[self.row()])
        alias = import_alias.lookup(cur, DEP, CHAIN, KF, repository=object())
        self.assertEqual(alias, import_alias.Alias(KF, NOTE, "note", "kf:shared"))
        self.assertIn("has_function_privilege", cur.calls[0][0])
        self.assertEqual(cur.calls[1], (import_alias.MAPPED_SQL, (DEP, CHAIN, KF)))

    def test_direct_mode_reads_the_table(self):
        cur = Cursor(rows=[self.row(DOC, "document", "kf:attachment")])
        alias = import_alias.lookup(cur, DEP, None, "kf:attachment/att_" + "c" * 26)
        self.assertEqual((alias.native_ref, alias.target_kind, alias.kf_category), (DOC, "document", "kf:attachment"))
        self.assertIn("has_table_privilege", cur.calls[0][0])
        self.assertEqual(cur.calls[1], (import_alias.DIRECT_SQL, (DEP, "kf:attachment/att_" + "c" * 26)))

    def test_no_readable_map_is_no_alias_and_reads_nothing_more(self):
        cur = Cursor(present=False, rows=[self.row()])
        self.assertIsNone(import_alias.lookup(cur, DEP, CHAIN, KF, repository=object()))
        self.assertEqual(len(cur.calls), 1)

    def test_malformed_or_inconsistent_rows_are_no_alias(self):
        for rows in ([], [self.row(), self.row()], [self.row(DOC)], [self.row(kind="document")],
                     [self.row(category="kf:attachment")], [self.row(DOC, "document", "kf:shared")],
                     [self.row(category="relaybrain:note-note")], [self.row("note/xyz")], [self.row(None)]):
            self.assertIsNone(import_alias.lookup(Cursor(rows=rows), DEP, CHAIN, KF, repository=object()), rows)

    def test_only_valid_kf_refs_are_looked_up(self):
        for ref in (None, "note/" + "a" * 32, "kf:", "kf:" + "a" * 510, "kf:a b", "kf:\x00", 7):
            cur = Cursor(rows=[self.row()])
            self.assertIsNone(import_alias.lookup(cur, DEP, CHAIN, ref, repository=object()))
            self.assertEqual(cur.calls, [])
        self.assertTrue(import_alias.wanted("kf:" + "a" * 509))

    def test_the_head_must_be_of_the_rows_kind(self):
        note = import_alias.Alias(KF, NOTE, "note", "kf:shared")
        doc = import_alias.Alias("kf:attachment/x", DOC, "document", "kf:attachment")
        self.assertTrue(import_alias.head_agrees(note, "relaybrain:note-decision"))
        self.assertFalse(import_alias.head_agrees(note, "relaybrain:document"))
        self.assertTrue(import_alias.head_agrees(doc, "relaybrain:document"))
        for category in ("relaybrain:document-text", "relaybrain:large-media", "relaybrain:note-note", None):
            self.assertFalse(import_alias.head_agrees(doc, category))

    def test_the_alias_categories_are_the_0033_check(self):
        from pathlib import Path
        sql = (Path(native.__file__).parent / "sql" / "0033_vault_import_map.sql").read_text("utf-8")
        start = sql.index("kf_category text NOT NULL CHECK(kf_category IN")
        listed = sql[start:sql.index("))", start)]
        self.assertEqual({c for c in import_alias.ALIAS_CATEGORIES if "'%s'" % c in listed}, import_alias.ALIAS_CATEGORIES)
        self.assertEqual(listed.count("'kf:"), len(import_alias.ALIAS_CATEGORIES))


def attempt(categories=()):
    claims = VerifiedClaims("iss", "aud", "sub", ())
    return fa.Attempt("33333333-3333-4333-8333-333333333333", "0" * 64, "get", "0" * 64, claims,
                      ("sub", None, "iss", "aud", "relayhall-core"), None, (CHAIN,), ("docs",), tuple(categories), None)


class Head(SimpleNamespace):
    pass


class SourceTests(unittest.TestCase):
    def source(self, drivers=(), alias=None, head_category="relaybrain:note-note"):
        src = object.__new__(native.Source)
        src.drivers = tuple(drivers)
        src.deployment = SimpleNamespace(id=DEP)
        src.chain = CHAIN
        src.repository = None
        src.lookups, src.hydrated, src.candidates = [], [], []

        @contextlib.contextmanager
        def checkout():
            yield None
        src.checkout = checkout
        src._import_alias = lambda ref: (src.lookups.append(ref), alias)[1]

        def hydrate(owner, reference, f, scope):
            src.hydrated.append((reference, dict(f)))
            return Head(reference=reference, category=head_category, compartment=CHAIN), b"bytes"
        src.hydrate = hydrate

        def hydrate_candidate(owner, reference, f, scope):
            src.candidates.append(reference)
            return Head(reference=reference, category="kf:shared", compartment=CHAIN), b"kf", "ext", "s", None
        src._hydrate_candidate = hydrate_candidate
        return src

    def owner(self, categories=()):
        return SimpleNamespace(attempt=attempt(categories))

    def test_a_kf_ref_no_driver_serves_is_answered_by_its_mapped_native_object(self):
        src = self.source(alias=import_alias.Alias(KF, NOTE, "note", "kf:shared"))
        owner = self.owner()
        head, data, ext, category = src._get_candidate(owner, {"ref": KF}, {"version": 2, "kinds": ["docs"]}, None)
        self.assertEqual((head.reference, data, ext, category), (NOTE, b"bytes", None, "kf:shared"))
        self.assertEqual(src.lookups, [KF])
        self.assertEqual(src.candidates, [])
        self.assertEqual(owner.attempt.categories, ())

    def test_while_a_driver_serves_kf_refs_the_alias_never_engages(self):
        kf_driver = SimpleNamespace(ref_prefix="kf:", hydrate=lambda *a: None)
        src = self.source(drivers=[kf_driver], alias=import_alias.Alias(KF, NOTE, "note", "kf:shared"))
        head, _d, ext, category = src._get_candidate(self.owner(), {"ref": KF}, {"version": 2, "kinds": ["docs"]}, None)
        self.assertEqual((head.reference, ext, category, src.lookups), (KF, "ext", "kf:shared", []))

    def test_native_refs_take_the_ordinary_read(self):
        src = self.source(alias=import_alias.Alias(KF, NOTE, "note", "kf:shared"))
        _h, _d, _e, category = src._get_candidate(self.owner(), {"ref": NOTE}, {"version": 2, "kinds": ["docs"]}, None)
        self.assertEqual((src.candidates, src.lookups, category), ([NOTE], [], "kf:shared"))

    def test_the_pinned_filter_is_checked_against_the_old_category_and_dropped_for_the_native_read(self):
        src = self.source(alias=import_alias.Alias(KF, NOTE, "note", "kf:shared"))
        owner = self.owner(("kf:shared", "kf:public"))
        f = {"version": 2, "kinds": ["docs"], "categories": ["kf:shared", "kf:public"]}
        head, _d, _e, category = src._get_candidate(owner, {"ref": KF}, f, None)
        self.assertEqual(category, "kf:shared")
        self.assertEqual(src.hydrated, [(NOTE, {"version": 2, "kinds": ["docs"]})])
        self.assertEqual(owner.attempt.categories, ("relaybrain:note-note",))   # the final re-check's narrowing
        with self.assertRaises(native.ContentRefused):
            src._get_candidate(self.owner(("kf:private",)), {"ref": KF},
                               {"version": 2, "kinds": ["docs"], "categories": ["kf:private"]}, None)

    def test_refusals(self):
        with self.assertRaises(native.ContentRefused):              # unmapped
            self.source(alias=None)._get_candidate(self.owner(), {"ref": KF}, {"version": 2, "kinds": ["docs"]}, None)
        with self.assertRaises(native.ContentRefused):              # the head is not of the row's kind
            self.source(alias=import_alias.Alias(KF, NOTE, "note", "kf:shared"), head_category="relaybrain:document") \
                ._get_candidate(self.owner(), {"ref": KF}, {"version": 2, "kinds": ["docs"]}, None)

    def test_the_request_filter_admits_the_old_categories_only_for_such_a_get(self):
        src = self.source()
        def owner(tool, operation, ref):
            o = object.__new__(native.RequestOwner)
            o.source, o.tool, o.operation = src, tool, operation
            return o._alias_categories({"ref": ref})
        self.assertEqual(owner("get", "get", KF), import_alias.ALIAS_CATEGORIES)
        self.assertEqual(owner("get", "get", NOTE), frozenset())
        self.assertEqual(owner("get", "neighbourhood", KF), frozenset())
        self.assertEqual(owner("search", "search", KF), frozenset())
        src.drivers = (SimpleNamespace(ref_prefix="kf:", hydrate=lambda *a: None),)
        self.assertEqual(owner("get", "get", KF), frozenset())


if __name__ == "__main__":
    unittest.main()
