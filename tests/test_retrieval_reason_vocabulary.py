"""Pin the retrieval-reason vocabulary divergence observed at this tip. Tests only; no source change.

WHAT THIS RECORDS, AND WHAT IT DOES NOT. `80ffd828` section 3 says a partial retrieval carries "at
least one bounded reason" drawn from four. That defines **what may be cited**. It does **not** establish
that every allowed reason must be producible, and **nothing here asserts such a duty**. This module
records which members of the frozen vocabulary are produced at this tip and which are not. Whether the
unproduced ones are obligated is not settled by any text read for this work and is not decided here —
which is why the recorded set is named `UNEMITTED_AT_THIS_TIP` and never `OWED`.

The invariant is deliberately a set, not a count: a count-based pin survives swapping one absent reason
for another.

Two census hazards this module is built around, both live in the tree:

- `foundation/postgres/access_encoding.py` defines a module-level, importable, obvious frozenset named
  `REASONS` holding AUDIT reason codes, including `store_unavailable` with an UNDERSCORE. The retrieval
  vocabulary is a different thing: `store-unavailable` with a HYPHEN, held in an ANONYMOUS INLINE TUPLE
  inside a `require(...)` call with no name at all. A test reaching for the obvious symbol gets the
  wrong vocabulary, so this module never imports `REASONS` and drives the validator instead.
- `lexical.py` contains the string "deadline" as a parameter-validation message, not a reason emission.
  The emitted set is therefore observed by driving the real search path, not by searching for strings.
"""
import io
import json
import os
import re
import threading
import unittest

from relaybrain import service as service_module
from relaybrain.service import Service
from relaybrain.foundation.postgres import access_encoding as enc

SCHEMA_PATH = os.path.join(os.path.dirname(service_module.__file__), "contracts", "selector-v2.schema.json")
SRC_ROOT = os.path.dirname(service_module.__file__)

# Recorded, not required: members of the frozen vocabulary with no producer anywhere at this tip.
UNEMITTED_AT_THIS_TIP = frozenset({"acl-stale", "ingest-stale"})

# A string that is not a member of the vocabulary, used as the negative control on the probe.
NOT_A_MEMBER = "definitely-not-a-bounded-reason"


def schema_reason_vocabulary():
    """The reasons enum, read from the published schema rather than retyped here.

    Driven from the file so that a fifth member added later is exercised by construction instead of
    being silently skipped by a fixed candidate literal.
    """
    with io.open(SCHEMA_PATH, encoding="utf-8") as handle:
        document = json.load(handle)
    found = []

    def walk(node):
        if isinstance(node, dict):
            properties = node.get("properties")
            if isinstance(properties, dict) and isinstance(properties.get("reasons"), dict):
                items = properties["reasons"].get("items")
                if isinstance(items, dict) and isinstance(items.get("enum"), list):
                    found.append(tuple(items["enum"]))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(document)
    return found


def validator_verdict(reason):
    """Drive the real validator with one candidate and report (accepted, refusal_reason).

    `access_encoding.result_fingerprint` is a pure function over the standard library, so it is called
    directly. Only `ValueError` is caught, which is what `require` raises: any other exception is a
    fault in this harness and must surface rather than be recorded as a rejection.
    """
    try:
        enc.result_fingerprint("results", (), b"", status="partial", reasons=(reason,))
        return True, None
    except ValueError as error:
        return False, str(error)


class _FakeGuardian:
    control = None

    def __init__(self, scope):
        self._scope, self.audits = frozenset(scope), []

    def scope(self, claims, tool="authorize"):
        return self._scope

    def audit(self, tool, decision, reason, claims=None, query=None, refs=()):
        self.audits.append((tool, decision, reason))


class _ReturningDriver:
    compartments = None

    def query(self, q, scope, f, limit, deadline):
        return []


class _RaisingDriver:
    compartments = None

    def query(self, q, scope, f, limit, deadline):
        raise RuntimeError("engine down")


class _BlockingDriver:
    """Blocks until released. Never completes inside the compressed budget used below."""
    compartments = None

    def __init__(self):
        self.released = threading.Event()

    def query(self, q, scope, f, limit, deadline):
        self.released.wait(timeout=30)
        return []


class _CompressedClock:
    """First reading sets the deadline; every later reading is near it, leaving a small wait budget.

    `_search` reads the clock exactly twice: once to set `deadline = monotonic() + 3`, and once to
    compute `wait(timeout=deadline - monotonic())`. Returning 0.0 then 2.75 leaves a 0.25 s budget.
    This is a MARGIN, not determinism, and calling it determinism would be the over-claim: the
    returning driver finishes in microseconds while the blocking driver is held for 30 s, so the
    outcome is fixed by roughly five orders of magnitude rather than by which thread wins a race.

    The margin is a sound basis because **its only failure mode is loud**. If the returning driver
    were starved past the budget, no driver would have succeeded, `_search` raises `Unavailable`,
    and the test ERRORS. It cannot silently pass with a wrong result. A margin that could flip an
    assertion quietly would not be acceptable here.

    `readings` is asserted by the caller, not merely recorded: the two-read assumption is about the
    SUBJECT, so if `_search` gained a third read the second and third would return the same value,
    the budget arithmetic would change, and the module would otherwise pass or flake with nobody
    learning the stated assumption had broken.
    """

    def __init__(self):
        self.readings = 0

    def monotonic(self):
        self.readings += 1
        return 0.0 if self.readings == 1 else 2.75


def drive_search(drivers, clock=None):
    """Run the real `Service._search` and return the retrieval block it emitted."""
    guardian = _FakeGuardian({"c1"})
    service = Service(guardian, "/nonexistent-cas", drivers, ("relaybrain:note",))
    original = service_module.time
    if clock is not None:
        service_module.time = clock
    try:
        result = service._search({"q": "alpha", "limit": 5}, object(), {"kinds": ["docs"]})
    finally:
        service_module.time = original
    return result["retrieval"]


def emission_sites():
    """Every `failures.append("<literal>")` site under the package, as {literal: [file:line]}.

    A bounded static census, used only to cover the emission path this environment cannot run
    (`native.py` needs PostgreSQL). Its own control is that it must also find the sites that the driven
    tests exercise independently; if the pattern were wrong it would miss those and the comparison
    below would fail.

    BOUNDED HOW: the pattern matches a LITERAL argument only. An emission through a variable —
    `failures.append(reason)` — or through any other call shape is INVISIBLE to it. The census
    therefore bounds the paths it can see and does not establish that no other emission exists.
    """
    pattern = re.compile(r'failures\.append\("([^"]+)"\)')
    sites = {}
    for directory, _subdirs, names in os.walk(SRC_ROOT):
        if "__pycache__" in directory:
            continue
        for name in sorted(names):
            if not name.endswith(".py"):
                continue
            path = os.path.join(directory, name)
            with io.open(path, encoding="utf-8") as handle:
                for number, line in enumerate(handle, 1):
                    for literal in pattern.findall(line):
                        sites.setdefault(literal, []).append(
                            os.path.relpath(path, SRC_ROOT) + ":" + str(number))
    return sites


class ReasonVocabularyTests(unittest.TestCase):

    def setUp(self):
        vocabularies = schema_reason_vocabulary()
        self.assertEqual(len(vocabularies), 1,
                         "expected exactly one reasons enum in the schema; the probe is ambiguous otherwise")
        self.schema_vocabulary = frozenset(vocabularies[0])
        self.accepted = frozenset(r for r in self.schema_vocabulary if validator_verdict(r)[0])

    # ---- the probe, and its negative control

    def test_a_string_outside_the_vocabulary_is_refused_by_the_vocabulary_guard(self):
        """Negative control on the probe.

        Without it, a harness that built its call wrongly could trip an earlier guard and make every
        candidate look the same. Asserting the refusal reason is exactly "retrieval" binds the control
        to the vocabulary guard rather than to refusal in general.

        THIS ASSERTION IS THE SOLE DETECTOR OF A PERMISSIVE VALIDATOR, and the proof is attached
        rather than asserted: the preserved pairing log s5_mut13-vocab-control-pairing.txt injects a
        fault removing the vocabulary guard and runs the module twice — red with this assertion
        present, ENTIRELY GREEN with it removed. The structural reason is checkable in two lines of
        setUp: the accepted set is built by iterating the schema vocabulary only, so a validator that
        also accepts non-members yields an identical accepted set, every downstream invariant is
        unchanged, and nothing else in this module ever probes outside the vocabulary. Delete this
        assertion and that fault ships green.
        """
        accepted, refusal = validator_verdict(NOT_A_MEMBER)
        self.assertFalse(accepted)
        self.assertEqual(refusal, "retrieval")

    def test_the_validator_accepts_exactly_the_published_vocabulary(self):
        self.assertEqual(self.accepted, self.schema_vocabulary)
        self.assertTrue(self.accepted, "an empty accepted set means the probe never reached the guard")

    # ---- what the real search path emits

    def test_an_unavailable_store_emits_that_reason_through_the_real_search_path(self):
        retrieval = drive_search([_ReturningDriver(), _RaisingDriver()])
        self.assertEqual(retrieval["status"], "partial")
        self.assertEqual(retrieval["reasons"], ["store-unavailable"])

    def test_an_unfinished_store_emits_the_deadline_reason_through_the_real_search_path(self):
        blocking, clock = _BlockingDriver(), _CompressedClock()
        try:
            retrieval = drive_search([_ReturningDriver(), blocking], clock=clock)
        finally:
            blocking.released.set()
        self.assertEqual(retrieval["status"], "partial")
        self.assertEqual(retrieval["reasons"], ["deadline"])
        self.assertEqual(clock.readings, 2,
                         "the compressed budget assumes the search reads the clock exactly twice")

    def test_no_failure_emits_a_complete_block_with_no_reasons(self):
        """Control: the driven path can also produce the empty case, so a reason is a result."""
        retrieval = drive_search([_ReturningDriver()])
        self.assertEqual(retrieval, {"status": "complete", "reasons": []})

    # ---- the recorded divergence

    def observed_emitted(self):
        driven = set()
        driven.update(drive_search([_ReturningDriver(), _RaisingDriver()])["reasons"])
        blocking = _BlockingDriver()
        try:
            driven.update(drive_search([_ReturningDriver(), blocking], clock=_CompressedClock())["reasons"])
        finally:
            blocking.released.set()
        return frozenset(driven)

    def test_the_static_census_agrees_with_what_was_driven(self):
        sites = emission_sites()
        driven = self.observed_emitted()
        self.assertTrue(driven <= set(sites),
                        "the census pattern missed a site that was driven independently")
        self.assertEqual(set(sites), driven,
                         "census and driven sets differ; a site emits a reason the driven tests do not reach")
        for literal in driven:
            self.assertTrue(any(site.startswith("service.py") for site in sites[literal]))

    def test_the_difference_between_accepted_and_emitted_is_exactly_the_recorded_pair(self):
        """The tracked invariant, as a SET.

        Passes at this tip. Reddens if the vocabulary grows without a producer, and reddens if one of
        the recorded members gains a producer without this record being updated — the second is the
        useful failure, not a regression.
        """
        self.assertEqual(self.accepted - self.observed_emitted(), set(UNEMITTED_AT_THIS_TIP))

    def test_no_recorded_unemitted_reason_is_produced_at_this_tip(self):
        """DOMINATED, and must not be counted as independent coverage.

        Every fault this catches, the difference invariant above also catches: a recorded member
        gaining a producer moves it out of `accepted - emitted` and into this intersection at the
        same time, by construction. It is kept because it gives a clearer signature on that fault,
        not because it covers anything the difference invariant does not.
        """
        self.assertEqual(self.observed_emitted() & set(UNEMITTED_AT_THIS_TIP), set())

    def test_every_emitted_reason_is_one_the_validator_accepts(self):
        """Catches the plausible mistake the underscore hazard invites: appending the audit spelling."""
        self.assertTrue(self.observed_emitted() <= self.accepted)


if __name__ == "__main__":
    unittest.main()
