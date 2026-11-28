"""Admission tests for the RB-2 driver contract v1.0 prototype.

Every assertion reads what the code actually did — the recorded calls against a double, or the
envelope the driver actually emitted — never a value this file rebuilds and compares to itself.
No database, no network, no journal, no fusion path.
"""
import unittest

from relaybrain.drivers import protocol as p
from relaybrain.drivers.adapters import RefListAdapter


class RecordingDriver:
    """A conformant-by-default driver that records every query it receives."""

    def __init__(self, *, contract_version=p.CONTRACT_VERSION, operations=("query",), acl_modes=(),
                 envelope=None, hits=()):
        self.contract_version, self.operations, self.acl_modes = contract_version, operations, acl_modes
        self.calls = []
        self._envelope, self._hits = envelope, hits

    def capabilities(self):
        return p.Capabilities(contract_version=self.contract_version, operations=self.operations,
                              acl_modes=self.acl_modes)

    def query(self, **kwargs):
        self.calls.append(kwargs)
        if self._envelope is not None:
            return self._envelope
        return p.QueryEnvelope(hits=self._hits, truncated=False, checkpoint="hw-1", coverage={},
                               contract_version=p.CONTRACT_VERSION, driver_instance_id="rec-1",
                               elapsed_ms=0, status="ok")


def conformant_hit(rank=1):
    return p.Hit(urn="rb://s/n@" + "0" * 64, rank=rank, score_rationale_code="lexical-match")


class FakeRefDriver:
    """Stands in for FTSDriver/QdrantDriver: returns a bare list of refs, and records its calls."""

    def __init__(self, refs):
        self.refs, self.calls = refs, []

    def query(self, q, scope, f, limit, deadline):
        self.calls.append((q, frozenset(scope), limit))
        return list(self.refs)


class VersionGateTests(unittest.TestCase):
    def test_major_version_mismatch_refuses_with_the_contract_error_code(self):
        driver = RecordingDriver(contract_version="2.0")
        with self.assertRaises(p.DriverRefused) as caught:
            p.admit(driver)
        self.assertEqual(caught.exception.code, p.DRIVER_VERSION_UNSUPPORTED)

    def test_major_version_mismatch_issues_zero_queries(self):
        """D01's stronger half, asserted in its own right rather than folded into the error code.

        Refusing to load is not enough; the refusal path must issue no query. Read off the double's
        recorded calls, not inferred from the exception.

        What the split buys, stated accurately and per mutant, because it differs:

        - A COARSE reordering that displaces the truthfulness check along with the version gate
          is caught by the declared-operation test too, which asserts an empty call list and
          does not depend on the version gate at all. There the split is not necessary.
        - A NARROW reordering that moves ONLY the version gate past the probe (mutant P1) is
          caught by this assertion alone; the error-code test stays green.

        So the split isolates the ordering property and makes the signature diagnostic, and it
        is load-bearing for the narrow mutant only. An earlier report claimed necessity in
        general from a log of the coarse mutant; that was an overstatement and is withdrawn.
        """
        driver = RecordingDriver(contract_version="2.0")
        with self.assertRaises(p.DriverRefused):
            p.admit(driver)
        self.assertEqual(driver.calls, [], "refusal path issued a query")
        # Control: the same double DOES record a call when the version matches, so an empty call log
        # is evidence of the gate rather than of a driver that never records.
        ok = RecordingDriver()
        p.admit(ok)
        self.assertEqual(len(ok.calls), 1)

    def test_a_minor_version_difference_is_not_a_major_mismatch(self):
        """Section 1 gates on MAJOR mismatch; a minor difference must not refuse loading."""
        driver = RecordingDriver(contract_version="1.7")
        self.assertEqual(p.admit(driver).tier, p.Tier.PROVISIONAL)   # provisional for other reasons
        self.assertEqual(len(driver.calls), 1)                        # it was admitted far enough to probe


class TruthfulCapabilityTests(unittest.TestCase):
    def test_a_declared_operation_the_driver_does_not_implement_refuses(self):
        """The falsifiable backing for the enum: declaring is not supporting."""
        driver = RecordingDriver(operations=("query", "retract"))
        self.assertFalse(hasattr(driver, "retract"))
        with self.assertRaises(p.DriverRefused) as caught:
            p.admit(driver)
        self.assertEqual(caught.exception.code, p.DECLARED_OPERATION_ABSENT)
        self.assertEqual(caught.exception.detail, "retract")
        self.assertEqual(driver.calls, [])

    def test_an_operation_name_outside_the_contract_refuses(self):
        driver = RecordingDriver(operations=("query", "teleport"))
        with self.assertRaises(p.DriverRefused) as caught:
            p.admit(driver)
        self.assertEqual(caught.exception.code, p.UNKNOWN_OPERATION)

    def test_an_acl_mode_outside_the_contract_refuses(self):
        driver = RecordingDriver(acl_modes=("trust-me",))
        with self.assertRaises(p.DriverRefused) as caught:
            p.admit(driver)
        self.assertEqual(caught.exception.code, p.UNKNOWN_ACL_MODE)

    def test_a_truthfully_declared_implemented_operation_is_accepted(self):
        """Not vacuous: the same shape that refuses above is accepted when the method exists."""
        class WithRetract(RecordingDriver):
            def retract(self, **kwargs):
                return {}

        driver = WithRetract(operations=("query", "retract"))
        self.assertEqual(p.admit(driver).operations, ("query", "retract"))

    def test_the_declarable_set_is_seven_and_excludes_capabilities(self):
        self.assertEqual(len(p.OPERATIONS), 7)
        self.assertNotIn("capabilities", p.OPERATIONS)
        self.assertEqual(p.OPERATIONS,
                         ("query", "ingest", "rebuild", "retract", "apply_acl", "health", "decommission"))


class ProbeTests(unittest.TestCase):
    def test_hits_returned_for_an_empty_scope_refuse(self):
        driver = RecordingDriver(hits=(conformant_hit(),))
        with self.assertRaises(p.DriverRefused) as caught:
            p.admit(driver)
        self.assertEqual(caught.exception.code, p.PROBE_CONTRACT_VIOLATION)

    def test_a_non_envelope_return_refuses(self):
        class Bad(RecordingDriver):
            def query(self, **kwargs):
                self.calls.append(kwargs)
                return {"hits": []}

        with self.assertRaises(p.DriverRefused) as caught:
            p.admit(Bad())
        self.assertEqual(caught.exception.code, p.PROBE_CONTRACT_VIOLATION)

    def test_the_probe_runs_with_an_empty_scope_by_default(self):
        driver = RecordingDriver()
        p.admit(driver)
        self.assertEqual(driver.calls[0]["scope"], frozenset())


class TierTests(unittest.TestCase):
    def test_a_driver_emitting_every_mandatory_field_reaches_conformant(self):
        """The CONFORMANT branch is reachable, so the tier distinction is real and not decorative."""
        driver = RecordingDriver(hits=(conformant_hit(),))
        admission = p.admit(driver, probe_scope=frozenset({"c1"}))
        self.assertEqual(admission.tier, p.Tier.CONFORMANT)
        self.assertEqual(admission.reasons, ())
        self.assertIs(p.admit_for_production(driver, probe_scope=frozenset({"c1"})).tier, p.Tier.CONFORMANT)

    def test_unset_mandatory_envelope_fields_cannot_be_admitted_for_production(self):
        envelope = p.QueryEnvelope(hits=(conformant_hit(),), truncated=False, checkpoint=p.UNSET,
                                   coverage=p.UNSET, contract_version=p.CONTRACT_VERSION,
                                   driver_instance_id="d1", elapsed_ms=0, status="ok")
        driver = RecordingDriver(envelope=envelope)
        admission = p.admit(driver, probe_scope=frozenset({"c1"}))
        self.assertEqual(admission.tier, p.Tier.PROVISIONAL)
        self.assertEqual(admission.unset_envelope_fields, ("checkpoint", "coverage"))
        with self.assertRaises(p.DriverRefused) as caught:
            p.admit_for_production(driver, probe_scope=frozenset({"c1"}))
        self.assertEqual(caught.exception.code, p.NOT_FULLY_CONFORMANT)
        self.assertIn("checkpoint", caught.exception.detail)

    def test_an_unset_mandatory_hit_field_cannot_be_admitted_for_production(self):
        driver = RecordingDriver(hits=(p.Hit(urn=p.UNSET, rank=1, score_rationale_code="x"),))
        admission = p.admit(driver, probe_scope=frozenset({"c1"}))
        self.assertEqual(admission.tier, p.Tier.PROVISIONAL)
        self.assertEqual(admission.unset_hit_fields, ("urn",))
        with self.assertRaises(p.DriverRefused):
            p.admit_for_production(driver, probe_scope=frozenset({"c1"}))

    def test_a_probe_with_no_hits_can_never_reach_conformant(self):
        """Absence of a negative signal is not a positive result: no emitted hit, no conformance."""
        driver = RecordingDriver(hits=())
        admission = p.admit(driver)
        self.assertTrue(admission.hit_fields_unverified)
        self.assertEqual(admission.unset_hit_fields, ())        # nothing observed, nothing claimed
        self.assertEqual(admission.tier, p.Tier.PROVISIONAL)
        self.assertIn("hit-level fields unverified", " ".join(admission.reasons))
        with self.assertRaises(p.DriverRefused):
            p.admit_for_production(driver)


class QueryAbsentTests(unittest.TestCase):
    """A truthful capability set may omit `query`; that must refuse with a CODE, not an AttributeError."""

    class HealthOnlyDriver:
        def capabilities(self):
            return p.Capabilities(contract_version=p.CONTRACT_VERSION, operations=("health",))

        def health(self):
            return {"ready": True}

    def test_a_driver_not_declaring_query_refuses_with_a_code_not_an_attribute_error(self):
        driver = self.HealthOnlyDriver()
        # Control: its declaration is truthful, so the truthfulness check does not catch this and
        # the probe is genuinely reached. Without this, the test could pass for the wrong reason.
        self.assertIn("health", p.OPERATIONS)
        self.assertTrue(callable(driver.health))
        self.assertFalse(hasattr(driver, "query"))
        with self.assertRaises(p.DriverRefused) as caught:
            p.admit(driver)
        self.assertEqual(caught.exception.code, p.QUERY_UNSUPPORTED)

    def test_declaring_query_without_implementing_it_still_refuses_as_an_absent_operation(self):
        """The neighbouring case, so the two refusals stay distinguishable."""
        class DeclaresQueryOnly:
            def capabilities(self):
                return p.Capabilities(contract_version=p.CONTRACT_VERSION, operations=("query",))

        with self.assertRaises(p.DriverRefused) as caught:
            p.admit(DeclaresQueryOnly())
        self.assertEqual(caught.exception.code, p.DECLARED_OPERATION_ABSENT)


class UnsetSentinelTests(unittest.TestCase):
    def test_unset_is_distinguishable_from_none_and_false_and_has_no_truth_value(self):
        self.assertIsNot(p.UNSET, None)
        self.assertNotEqual(p.UNSET, False)
        self.assertNotEqual(p.UNSET, "")
        with self.assertRaises(TypeError):
            bool(p.UNSET)

    def test_a_field_explicitly_set_to_none_is_not_unset(self):
        """None is a value a driver could mean; only UNSET means 'no producer'."""
        envelope = p.QueryEnvelope(hits=(conformant_hit(),), truncated=False, checkpoint=None,
                                   coverage=None, contract_version=p.CONTRACT_VERSION,
                                   driver_instance_id="d1", elapsed_ms=0, status="ok")
        admission = p.admit(RecordingDriver(envelope=envelope), probe_scope=frozenset({"c1"}))
        self.assertEqual(admission.unset_envelope_fields, ())
        self.assertEqual(admission.tier, p.Tier.CONFORMANT)


class AdapterTests(unittest.TestCase):
    def adapter(self, refs):
        return RefListAdapter(FakeRefDriver(refs), driver_instance_id="fts-1")

    def test_the_adapter_declares_only_the_operation_it_implements(self):
        caps = self.adapter([]).capabilities()
        self.assertEqual(caps.operations, ("query",))
        self.assertEqual(caps.contract_version, p.CONTRACT_VERSION)

    def test_the_adapter_is_provisional_and_refused_for_production(self):
        adapter = self.adapter(["a.md", "b.md"])
        admission = p.admit(adapter, probe_scope=frozenset({"c1"}))
        self.assertEqual(admission.tier, p.Tier.PROVISIONAL)
        self.assertEqual(admission.unset_envelope_fields, ("checkpoint", "coverage"))
        self.assertEqual(admission.unset_hit_fields, ("score_rationale_code", "urn"))
        with self.assertRaises(p.DriverRefused) as caught:
            p.admit_for_production(adapter, probe_scope=frozenset({"c1"}))
        self.assertEqual(caught.exception.code, p.NOT_FULLY_CONFORMANT)

    def test_the_adapter_deduplicates_before_assigning_rank_so_rank_is_unique(self):
        """b65b154b section 2 requires unique rank; both service-side repairs are downstream of here."""
        adapter = self.adapter(["dup.md", "dup.md", "other.md", "dup.md"])
        envelope = adapter.query(scope=frozenset({"c1"}), q="x", limit=8)
        ranks = [hit.rank for hit in envelope.hits]
        self.assertEqual(ranks, [1, 2])
        self.assertEqual(len(ranks), len(set(ranks)))
        self.assertEqual([hit.local_ref for hit in envelope.hits], ["dup.md", "other.md"])

    def test_the_adapter_never_puts_a_ref_in_the_urn_field(self):
        adapter = self.adapter(["a.md"])
        envelope = adapter.query(scope=frozenset({"c1"}), q="x", limit=8)
        self.assertIs(envelope.hits[0].urn, p.UNSET)
        self.assertEqual(envelope.hits[0].local_ref, "a.md")

    def test_an_empty_scope_reaches_the_wrapped_driver_zero_times(self):
        inner = FakeRefDriver(["a.md"])
        envelope = RefListAdapter(inner, driver_instance_id="fts-1").query(scope=frozenset(), q="x", limit=8)
        self.assertEqual(inner.calls, [])
        self.assertEqual(envelope.hits, ())

    def test_truncated_keeps_the_conservative_direction(self):
        at_limit = self.adapter(["a", "b"]).query(scope=frozenset({"c1"}), q="x", limit=2)
        self.assertIs(at_limit.truncated, True)
        under = self.adapter(["a"]).query(scope=frozenset({"c1"}), q="x", limit=2)
        self.assertIs(under.truncated, False)

    def test_truncated_measures_the_raw_length_not_the_deduplicated_one(self):
        """The only case where pre- and post-dedup directions diverge, which dedup introduced.

        `service.py:108` reads `any(len(ranking) >= limit ...)` over the RAW ranking. Three raw
        refs of which two are identical, at a limit of three, is true on that direction and false
        on the deduplicated count. Without this case the truncation test never exercises the
        divergence, so a mutant named for losing the conservative direction dies for the wrong
        reason — a test measuring less than its name, which is the class this lane keeps finding.
        """
        envelope = self.adapter(["dup", "dup", "other"]).query(scope=frozenset({"c1"}), q="x", limit=3)
        self.assertEqual([hit.local_ref for hit in envelope.hits], ["dup", "other"])   # dedup happened
        self.assertEqual([hit.rank for hit in envelope.hits], [1, 2])                  # rank stays unique
        self.assertIs(envelope.truncated, True, "raw length reached the limit; dedup must not hide it")


if __name__ == "__main__":
    unittest.main()
