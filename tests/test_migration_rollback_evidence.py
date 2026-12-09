"""Post-import write evidence in reverse_export and rollback_decision (contract :57, card 635af901 slice 5).

Every count assertion here is read off the statements reverse_export actually issued against the recording
double, never off a list this module rebuilds. The table names are written down as literals with their
schema coordinates so the module constant is measured against the SQL files, not against itself.
No database, no connection, no vectors.
"""
import inspect
import io
import json
import os
import re
import shutil
import tempfile
import traceback
import unittest

from relaybrain.foundation.postgres import migration_equality as me
from tests.test_migration_equality import AUD, DEPLOYMENT, ISS, MAPPING, FakeConnection, bootstrapped, build_fixture

# Outside anchor. Each name and the presence or absence of its deployment column was read off
# src/relaybrain/foundation/postgres/sql/*.sql at the coordinate in the comment; nothing here is
# derived from migration_equality.py, so dropping a table from the module constant reddens this file.
SCHEMA_SCOPED = {
    "rb_lexical.entries": "0008_lexical_capability.sql:4 deployment_id:5",
    "rb_content.revisions": "0012_revisions_and_chunks.sql:40 deployment_id:41",
    "rb_model.chunks": "0012_revisions_and_chunks.sql:62 deployment_id:63",
    "rb_model.projections": "0013_projections.sql:30 deployment_id:31",
    "rb_model.processing_generations": "0011_generations.sql:13 deployment_id:14",
    "rb_model.vector_artifacts": "0011_generations.sql:60 deployment_id:61",
    "rb_model.generation_heads": "0011_generations.sql:80 deployment_id:81",
    "rb_model.rollback_preparations": "0011_generations.sql:94 deployment_id:95",
    "rb_lexical.lexical_chunks": "0018_lexical_chunks.sql:15 deployment_id:16",
    # E580 (defence in depth): the note tables are counted, although today every note also adds a head and a revision.
    "rb_notes.notes": "0017_notes.sql:107 deployment_id:108",
    "rb_notes.links": "0017_notes.sql:135 deployment_id:136",
}
SCHEMA_UNSCOPED = {
    "rb_content.objects": "0009_content_and_jobs.sql:7 no deployment column",
    "rb_jobs.outbox": "0009_content_and_jobs.sql:16 no deployment column",
    "rb_jobs.jobs": "0009_content_and_jobs.sql:24 no deployment column",
}
# 0028 (CodeMap CM-2a): the owner-only registries are migration catalogs, not deployment data: no deployment column,
# nothing an import writes or a rollback decision counts.
SCHEMA_REGISTRIES = {
    "rb_publication.door_registry": "0028_codemap_foundations.sql no deployment column (migration owner only)",
    "rb_erasure.step_registry": "0028_codemap_foundations.sql no deployment column (migration owner only)",
    "rb_erasure.table_registry": "0028_codemap_foundations.sql no deployment column (migration owner only)",
}
# Deployment-scoped tables that nothing in the decision measures and no reversible section reconstructs.
# Read off the same SQL files, independently of the module, so dropping one from the module constant reddens.
SCHEMA_UNMEASURED_SCOPED = {
    "rb_access.channel_samples": "0004_channel_samples.sql:2 deployment_id:3",
    "rb_authority.lifecycle_logins": "0005_lifecycle_capabilities.sql:4 deployment_id:6",
    "rb_access.channel_logins": "0006_channel_capability.sql:2 deployment_id:4",
    "rb_access.native_logins": "0007_native_capabilities.sql:2 deployment_id:3",
    "rb_provider.configs": "0010_provider_configs.sql:12 deployment_id:13",
    "rb_provider.digestion_settings": "0030_provider_kinds_and_digestion_settings.sql:39 deployment_id:40",
    "rb_erasure.requests": "0014_erasure.sql:35 deployment_id:36",
    "rb_erasure.steps": "0014_erasure.sql:52 deployment_id:53",
    "rb_erasure.horizons": "0014_erasure.sql:68 deployment_id:69",
    "rb_model.rollback_verifications": "0015_rollback_verifier.sql:33 deployment_id:34",
    "rb_governor.proposals": "0019_governor.sql:38 deployment_id:39",
    "rb_governor.jti": "0019_governor.sql:110 deployment_id:111",
    "rb_governor.ledger": "0019_governor.sql:120 deployment_id:121",
    "rb_documents.documents": "0022_documents.sql:50 deployment_id:51",
    "rb_documents.large_media_chunks": "0031_erasure_extension_and_quotas.sql:67 deployment_id:68",
    "rb_documents.quota_policies": "0031_erasure_extension_and_quotas.sql:111 deployment_id:112",
    "rb_documents.project_quotas": "0031_erasure_extension_and_quotas.sql:123 deployment_id:124",
    "rb_documents.account_daily_usage": "0031_erasure_extension_and_quotas.sql:133 deployment_id:134",
    "rb_import.sessions": "0033_vault_import_map.sql:48 deployment_id:49",
    "rb_import.ref_map": "0033_vault_import_map.sql:164 deployment_id:165",
    "rb_governor.document_proposals": "0022_documents.sql:88 deployment_id:89",
    "rb_authority.shared_writer_generations": "0027_pg_cutover_parity_and_audit_archive.sql:99 deployment_id:100",
    "rb_authority.shared_writers": "0027_pg_cutover_parity_and_audit_archive.sql:106 deployment_id:107",
    "rb_governor.kf_proposals": "0027_pg_cutover_parity_and_audit_archive.sql:656 deployment_id:657",
    "rb_archive.cutover_manifests": "0027_pg_cutover_parity_and_audit_archive.sql:695 deployment_id:696",
    "rb_archive.legacy_sqlite_events": "0027_pg_cutover_parity_and_audit_archive.sql:715 deployment_id:716",
    "rb_archive.legacy_sqlite_write_proposals": "0027_pg_cutover_parity_and_audit_archive.sql:728 deployment_id:729",
}
OTHER = "00000000-0000-0000-0000-0000000000ff"  # a second deployment sharing the estate
SQL_DIR = os.path.dirname(inspect.getfile(me)) + "/sql"


def schema_census():
    """Parse sql/*.sql for CREATE TABLE and whether the body declares a deployment_id column.

    An outside anchor for the module's hand-written census: the module never parses SQL, so this is a
    second, independent derivation rather than the parser checking itself. It is cross-checked below
    against the hand-copied literals above, so a bug in this parser cannot pass unnoticed either.
    """
    scoped, unscoped = set(), set()
    for name in sorted(os.listdir(SQL_DIR)):
        if not re.match(r"^\d{4}_.*\.sql$", name):
            continue
        with io.open(SQL_DIR + "/" + name, encoding="utf-8") as fh:
            text = fh.read()
        for m in re.finditer(r"CREATE TABLE ([\w.]+)\(", text):
            # Balanced-paren body: columns may be packed onto one line and the table may close with "));".
            depth, i = 1, m.end()
            while depth:
                depth += {"(": 1, ")": -1}.get(text[i], 0)
                i += 1
            body = text[m.end():i - 1]
            declared = re.search(r"(?:^|[(,])\s*deployment_id\s+uuid", body, re.M)
            (scoped if declared else unscoped).add(m.group(1))
    return scoped, unscoped
COUNT = re.compile(r"^SELECT count\(\*\) AS n FROM ([\w.]+)( WHERE deployment_id=%s)?$")


def counts_issued(log):
    """Every count statement the function issued, as {table: (scoped?, params)} plus the raw order."""
    seen, order = {}, []
    for sql, params in log:
        m = COUNT.match(sql)
        if m:
            order.append(m.group(1))
            seen[m.group(1)] = (m.group(2) is not None, params)
    return seen, order


def refusal_frames(case, call):
    """Run call(), require a MigrationRefused, and return (message, function names on its traceback).

    A guard is bound to ITS function rather than to its message, because "mapping type" and
    "configured identity mismatch" each appear TWICE in the module (plan_import:332 and
    reverse_export:541; apply_plan:500 and reverse_export:546), so a message fragment alone cannot
    say which function refused. unittest's assertRaises detaches the traceback, so this captures it.
    """
    try:
        call()
    except me.MigrationRefused as exc:
        return str(exc), [f.name for f in traceback.extract_tb(exc.__traceback__)]
    case.fail("expected MigrationRefused, none raised")


class RollbackEvidenceTests(unittest.TestCase):
    def setUp(self):
        import os
        self.dir = tempfile.mkdtemp()
        self.cas = self.dir + "/cas"
        os.mkdir(self.cas)
        self.control, self.ids = build_fixture(self.dir + "/control.db", cas=self.cas)
        with self.control.connect() as c:
            self.export_obj = me.export_legacy(c, cas=self.cas)
        self.plan = me.plan_import(self.export_obj, MAPPING, config_version="v1")
        self.db = bootstrapped()
        me.apply_plan(FakeConnection(self.db), self.export_obj, MAPPING, config_version="v1")
        # The import writes rb_content.objects itself, so that unscoped table is already non-zero here.
        # Anchored on the plan, not on the double's state.
        self.imported_objects = len(self.plan["content_objects"])
        assert self.imported_objects > 0

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def reverse(self):
        connection = FakeConnection(self.db)
        return me.reverse_export(connection, MAPPING), connection.log

    def decide(self):
        reverse, log = self.reverse()
        verdict = me.round_trip(self.export_obj, reverse)
        self.assertTrue(verdict["lossless"], verdict["sections"])  # only the evidence differs in these cases
        return me.rollback_decision(verdict, reverse, self.plan), reverse, log

    def stage(self, table, rows):
        self.db.setdefault(table, []).extend(rows)

    # ---- the counts are read off the statements, not rebuilt

    def test_every_measured_count_is_read_off_the_statement_that_produced_it(self):
        # Distinct, non-transposable populations so a swapped pair reddens.
        staged = {"rb_model.chunks": 3, "rb_model.processing_generations": 2, "rb_model.vector_artifacts": 5,
                  "rb_model.generation_heads": 1, "rb_model.rollback_preparations": 4, "rb_lexical.entries": 6,
                  "rb_content.objects": 9, "rb_jobs.outbox": 7, "rb_jobs.jobs": 8, "rb_model.projections": 10,
                  "rb_lexical.lexical_chunks": 11, "rb_notes.notes": 12, "rb_notes.links": 13}
        for table, n in staged.items():
            self.stage(table, [{"deployment_id": DEPLOYMENT, "n": i} for i in range(n)] if table in SCHEMA_SCOPED
                       else [{"n": i} for i in range(n)])
        reverse, log = self.reverse()
        issued, order = counts_issued(log)
        # C1 completeness: exactly the schema census above was counted, once each.
        self.assertEqual(sorted(issued), sorted(set(SCHEMA_SCOPED) | set(SCHEMA_UNSCOPED) | {"rb_access.decisions"}))
        self.assertEqual(len(order), len(set(order)), order)
        writes = reverse["post_import_writes"]
        reported = dict(writes["scoped"])
        reported.update(writes["unscoped"])
        # The reported keys come from the parsed statements, not from a list this test wrote.
        self.assertEqual(sorted(reported), sorted(t for t in issued if t != "rb_access.decisions"))
        staged["rb_content.revisions"] = self.plan["counts"]["rb_content.revisions"]  # written by the import itself
        staged["rb_content.objects"] += self.imported_objects                          # ditto, and unscoped
        self.assertEqual(reported, staged)
        self.assertGreater(staged["rb_content.revisions"], 0)  # the planned baseline is not a vacuous zero

    def test_unscoped_counts_carry_no_deployment_predicate_and_scoped_ones_do(self):
        self.stage("rb_content.objects", [{"digest": "a" * 64}, {"digest": "b" * 64}])
        self.stage("rb_jobs.jobs", [{"id": "j1"}])
        self.stage("rb_model.chunks", [{"deployment_id": OTHER}])  # another deployment's row
        reverse, log = self.reverse()
        issued, _ = counts_issued(log)
        # Shape only. Membership completeness is NOT asserted here - it is relocated to
        # test_every_measured_count_is_read_off_the_statement_that_produced_it, so that dropping a table
        # from the module constant reddens completeness in exactly one place instead of two. The
        # behavioural anchors below keep this loop from being vacuous: they name three of the tables.
        self.assertTrue(issued)
        for table, shape in issued.items():
            if table in SCHEMA_UNSCOPED:
                self.assertEqual(shape, (False, ()), SCHEMA_UNSCOPED[table])
            else:
                self.assertEqual(shape, (True, (DEPLOYMENT,)), table)
        # Behavioural anchor, not just statement text: the predicate is what excludes the foreign row.
        self.assertEqual(reverse["post_import_writes"]["scoped"]["rb_model.chunks"], 0)
        self.assertEqual(reverse["post_import_writes"]["unscoped"]["rb_content.objects"], 2 + self.imported_objects)
        self.assertEqual(reverse["post_import_writes"]["unscoped"]["rb_jobs.jobs"], 1)

    def test_the_evidence_digest_covers_the_new_counters(self):
        before, _ = self.reverse()
        self.stage("rb_model.chunks", [{"deployment_id": DEPLOYMENT}])
        after, _ = self.reverse()
        self.assertEqual(before["section_hashes"], after["section_hashes"])  # reversible sections untouched
        self.assertNotEqual(before["evidence_digest"], after["evidence_digest"])
        self.assertNotEqual(before["digest"], after["digest"])
        self.stage("rb_jobs.outbox", [{"id": "o1"}])
        unscoped_moved, _ = self.reverse()
        self.assertNotEqual(unscoped_moved["evidence_digest"], after["evidence_digest"])
        # Forging a new counter back to its pre-write value is caught by the existing verifier unchanged.
        forged = json.loads(json.dumps(after))
        forged["post_import_writes"]["scoped"]["rb_model.chunks"] = 0
        with self.assertRaisesRegex(me.MigrationRefused, "reverse export hash mismatch"):
            me.verify_reverse(forged)

    # ---- the decision

    def test_a_staged_chunk_refuses_rollback_and_is_named(self):
        decision, _, _ = self.decide()
        self.assertEqual(decision["decision"], "matched-restore")  # control: the case is not pre-refused
        self.stage("rb_model.chunks", [{"deployment_id": DEPLOYMENT}])
        decision, _, _ = self.decide()
        self.assertEqual(decision["decision"], "refuse")
        self.assertEqual(decision["written_tables"], ["rb_model.chunks"])
        self.assertEqual(decision["post_import_writes"]["scoped"]["rb_model.chunks"], 1)

    def test_a_restaged_lexical_entry_refuses_rollback_and_is_named(self):
        self.stage("rb_lexical.entries", [{"deployment_id": DEPLOYMENT, "ref": "a1.md"}])
        decision, _, _ = self.decide()
        self.assertEqual(decision["decision"], "refuse")
        self.assertEqual(decision["written_tables"], ["rb_lexical.entries"])

    def test_a_note_row_written_after_the_import_refuses_rollback_and_is_named(self):
        # E580: a note row with no head and no revision (no write path makes one today) still refuses on its own.
        decision, _, _ = self.decide()
        self.assertEqual(decision["decision"], "matched-restore")  # control: the case is not pre-refused
        self.stage("rb_notes.notes", [{"deployment_id": OTHER, "ref": "note/" + "b" * 32}])  # another deployment's note
        decision, _, _ = self.decide()
        self.assertEqual(decision["decision"], "matched-restore")  # the predicate scopes the count
        self.stage("rb_notes.notes", [{"deployment_id": DEPLOYMENT, "ref": "note/" + "a" * 32}])
        decision, _, _ = self.decide()
        self.assertEqual(decision["decision"], "refuse")
        self.assertEqual(decision["written_tables"], ["rb_notes.notes"])
        self.assertEqual(decision["post_import_writes"]["scoped"]["rb_notes.notes"], 1)

    def test_a_link_row_written_after_the_import_refuses_rollback_and_is_named(self):
        decision, _, _ = self.decide()
        self.assertEqual(decision["decision"], "matched-restore")  # control
        self.stage("rb_notes.links", [{"deployment_id": DEPLOYMENT, "from_ref": "note/" + "a" * 32, "from_version": 1}])
        decision, _, _ = self.decide()
        self.assertEqual(decision["decision"], "refuse")
        self.assertEqual(decision["written_tables"], ["rb_notes.links"])
        self.assertEqual(decision["post_import_writes"]["scoped"]["rb_notes.links"], 1)

    def test_the_note_tables_are_counted_and_no_longer_named_unmeasured(self):
        decision, reverse, log = self.decide()
        self.assertEqual(decision["decision"], "matched-restore")
        issued, _ = counts_issued(log)
        for table in ("rb_notes.notes", "rb_notes.links"):
            self.assertEqual(issued.get(table), (True, (DEPLOYMENT,)), table)
            self.assertEqual(reverse["post_import_writes"]["scoped"].get(table), 0, table)
            self.assertIn(table, decision["coverage"]["measured"]["counted"])
            self.assertNotIn(table, decision["unmeasured_scoped"]["tables"])

    def test_revisions_at_or_below_the_planned_count_do_not_refuse(self):
        planned = self.plan["counts"]["rb_content.revisions"]
        self.assertGreater(planned, 1)
        decision, reverse, _ = self.decide()
        self.assertEqual(reverse["post_import_writes"]["scoped"]["rb_content.revisions"], planned)
        self.assertEqual(decision["decision"], "matched-restore")  # A1: the baseline is the planned count
        self.db["rb_content.revisions"].pop()
        decision, reverse, _ = self.decide()
        self.assertEqual(reverse["post_import_writes"]["scoped"]["rb_content.revisions"], planned - 1)
        self.assertEqual(decision["decision"], "matched-restore")  # A2: strictly below planned is still no write

    def test_one_revision_above_the_planned_count_refuses(self):
        planned = self.plan["counts"]["rb_content.revisions"]
        self.stage("rb_content.revisions", [{"deployment_id": DEPLOYMENT, "ref": "post-import.md"}])
        decision, reverse, _ = self.decide()
        self.assertEqual(reverse["post_import_writes"]["scoped"]["rb_content.revisions"], planned + 1)
        self.assertEqual(decision["decision"], "refuse")
        self.assertEqual(decision["written_tables"], ["rb_content.revisions"])

    def test_matched_restore_names_what_it_could_not_attribute(self):
        self.stage("rb_content.objects", [{"digest": "c" * 64}, {"digest": "d" * 64}])
        self.stage("rb_jobs.outbox", [{"id": "o1"}])
        self.stage("rb_jobs.jobs", [{"id": "j1"}, {"id": "j2"}, {"id": "j3"}])
        decision, _, _ = self.decide()
        self.assertEqual(decision["decision"], "matched-restore")
        token = decision["unattributed"]
        self.assertEqual(token["tables"], sorted(SCHEMA_UNSCOPED))
        self.assertEqual(token["counts"], {"rb_content.objects": 2 + self.imported_objects,
                                           "rb_jobs.outbox": 1, "rb_jobs.jobs": 3})
        self.assertIn("Q7", token["reason"])
        self.assertIn("not decisive", token["reason"])

    def test_the_two_original_signals_still_refuse_and_are_named(self):
        self.db["rb_access.decisions"].append({"deployment_id": DEPLOYMENT})
        decision, _, _ = self.decide()
        self.assertEqual(decision["decision"], "refuse")
        self.assertEqual(decision["written_tables"], ["rb_access.decisions"])
        self.db["rb_access.decisions"].clear()
        self.db["rb_access.chain_heads"].append({"deployment_id": DEPLOYMENT, "sequence": 4})
        decision, _, _ = self.decide()
        self.assertEqual(decision["decision"], "refuse")
        self.assertEqual(decision["written_tables"], ["rb_access.chain_heads"])
        self.assertEqual(decision["post_import_writes"]["chain_sequence"], 4)

    # ---- the baseline is named, not defaulted (root ruling, round 2)

    def test_a_missing_planned_baseline_refuses_instead_of_defaulting_to_zero(self):
        planned = self.plan["counts"]["rb_content.revisions"]
        reverse, _ = self.reverse()
        verdict = me.round_trip(self.export_obj, reverse)
        self.assertEqual(me.rollback_decision(verdict, reverse, self.plan)["decision"], "matched-restore")  # control
        crippled = json.loads(json.dumps(self.plan))
        del crippled["counts"]["rb_content.revisions"]
        self.assertEqual(reverse["post_import_writes"]["scoped"]["rb_content.revisions"], planned)
        with self.assertRaisesRegex(me.MigrationRefused, "no planned baseline for an import-written table"):
            me.rollback_decision(verdict, reverse, crippled)

    def test_a_plan_count_for_a_table_the_import_never_writes_is_not_adopted_as_a_baseline(self):
        # rb_model.chunks is measured but never import-written, so a plan count for it must be ignored,
        # not silently adopted. Nothing puts one there today; this constructs the case rather than waiting.
        self.stage("rb_model.chunks", [{"deployment_id": DEPLOYMENT}, {"deployment_id": DEPLOYMENT}])
        injected = json.loads(json.dumps(self.plan))
        injected["counts"]["rb_model.chunks"] = 5
        reverse, _ = self.reverse()
        verdict = me.round_trip(self.export_obj, reverse)
        self.assertEqual(reverse["post_import_writes"]["scoped"]["rb_model.chunks"], 2)
        decision = me.rollback_decision(verdict, reverse, injected)
        self.assertEqual(decision["decision"], "refuse")
        self.assertEqual(decision["written_tables"], ["rb_model.chunks"])

    def test_matched_restore_names_the_unmeasured_deployment_scoped_tables(self):
        decision, reverse, log = self.decide()
        self.assertEqual(decision["decision"], "matched-restore")
        token = decision["unmeasured_scoped"]
        self.assertEqual(token["tables"], sorted(SCHEMA_UNMEASURED_SCOPED))
        self.assertIn("deployment-scoped", token["reason"])
        self.assertIn("still yields matched-restore", token["reason"])
        # The two tokens are disjoint, and the claim that these are UNMEASURED is checked against what the
        # function actually did: none of them was counted, and none was reported.
        self.assertEqual(set(token["tables"]) & set(decision["unattributed"]["tables"]), set())
        issued, _ = counts_issued(log)
        self.assertEqual(set(token["tables"]) & set(issued), set())
        self.assertEqual(set(token["tables"]) & set(reverse["post_import_writes"]["scoped"]), set())
        # And the boundary is legible for a write the decision genuinely cannot see: a provider config
        # written after import does not disturb the verdict, which is exactly what the token discloses.
        self.stage("rb_provider.configs", [{"deployment_id": DEPLOYMENT}])
        after, _, _ = self.decide()
        self.assertEqual(after["decision"], "matched-restore")
        self.assertIn("rb_provider.configs", after["unmeasured_scoped"]["tables"])

    # ---- the coverage partition is exhaustive, and the verdict is not acceptance (root ruling, round 3)

    def test_the_schema_census_agrees_with_two_independent_derivations(self):
        scoped, unscoped = schema_census()
        self.assertEqual(len(scoped) + len(unscoped), 54)  # 0013..0022 -> 38; 0027 added six; 0028 three registries; 0030 digestion_settings; 0031 erasure+quotas; 0033 import sessions+ref map
        self.assertEqual(len(scoped), 47)
        # The hand-copied literals in this file and the parsed schema must agree, so neither alone is trusted.
        self.assertTrue(set(SCHEMA_SCOPED) <= scoped, sorted(set(SCHEMA_SCOPED) - scoped))
        self.assertTrue(set(SCHEMA_UNMEASURED_SCOPED) <= scoped, sorted(set(SCHEMA_UNMEASURED_SCOPED) - scoped))
        self.assertEqual(set(SCHEMA_UNSCOPED), unscoped - {"rb_authority.deployments"} - set(SCHEMA_REGISTRIES))
        # And the module's hand-written census is the parsed set exactly.
        self.assertEqual(set(me.SCOPED_TABLE_CENSUS), scoped)
        self.assertEqual(len(me.SCOPED_TABLE_CENSUS), len(set(me.SCOPED_TABLE_CENSUS)))

    def test_the_verdict_partitions_every_deployment_scoped_table_into_exactly_one_group(self):
        scoped, _ = schema_census()
        decision, _, log = self.decide()
        cover = decision["coverage"]
        groups = [cover["measured"]["counted"], cover["measured"]["deployment_drift"],
                  cover["covered_by_section_hash"], cover["unmeasured"]]
        flat = [t for g in groups for t in g]
        self.assertEqual(len(flat), len(set(flat)), "a table appears in two groups")
        self.assertEqual(set(flat), scoped, "the verdict's partition is not the schema's scoped set")
        self.assertEqual(set(cover["scoped_census"]), scoped)
        # No table is absent from all three: that is the property, asserted against the SQL, not the module.
        self.assertEqual(scoped - set(flat), set())
        # The "counted" group is what the function actually issued a deployment-scoped count for, plus
        # rb_access.chain_heads, whose max(sequence) read is not a count statement. Read off the log.
        issued, _ = counts_issued(log)
        scoped_issued = {t for t, (is_scoped, _p) in issued.items() if is_scoped}
        self.assertEqual(set(cover["measured"]["counted"]) - {"rb_access.chain_heads"}, scoped_issued)
        self.assertEqual(set(cover["unmeasured"]) & set(issued), set())

    def test_a_census_entry_in_no_coverage_group_refuses(self):
        # Stands in for a later migration adding a deployment-scoped table: it must refuse, not vanish.
        reverse, _ = self.reverse()
        verdict = me.round_trip(self.export_obj, reverse)
        self.assertEqual(me.rollback_decision(verdict, reverse, self.plan)["decision"], "matched-restore")  # control
        original = me.SCOPED_TABLE_CENSUS
        try:
            me.SCOPED_TABLE_CENSUS = original + ("rb_future.something",)
            with self.assertRaisesRegex(me.MigrationRefused, "in no coverage group: rb_future.something"):
                me.rollback_decision(verdict, reverse, self.plan)
        finally:
            me.SCOPED_TABLE_CENSUS = original
        self.assertEqual(me.rollback_decision(verdict, reverse, self.plan)["decision"], "matched-restore")

    def test_a_table_classified_in_two_coverage_groups_refuses(self):
        # The overlap check had no control until a surviving mutant found it. Classifying a measured table
        # ALSO as unmeasured keeps the union equal to the census, so only the overlap check can catch it.
        reverse, _ = self.reverse()
        verdict = me.round_trip(self.export_obj, reverse)
        self.assertEqual(me.rollback_decision(verdict, reverse, self.plan)["decision"], "matched-restore")  # control
        original = me.UNMEASURED_SCOPED_TABLES
        try:
            me.UNMEASURED_SCOPED_TABLES = original + ("rb_model.chunks",)  # already in SCOPED_WRITE_TABLES
            classified = [t for g in (me.SCOPED_WRITE_TABLES, me.SIGNAL_SCOPED_TABLES,
                                      me.DRIFT_COVERED_SCOPED_TABLES, me.SECTION_HASH_SCOPED_TABLES,
                                      me.UNMEASURED_SCOPED_TABLES) for t in g]
            self.assertEqual(set(classified), set(me.SCOPED_TABLE_CENSUS))  # the union check cannot catch this
            with self.assertRaisesRegex(me.MigrationRefused, "coverage groups overlap"):
                me.rollback_decision(verdict, reverse, self.plan)
        finally:
            me.UNMEASURED_SCOPED_TABLES = original
        self.assertEqual(me.rollback_decision(verdict, reverse, self.plan)["decision"], "matched-restore")

    def test_a_census_that_repeats_a_table_refuses(self):
        # Swept as a class after a surviving mutant showed a guard written this round was uncontrolled:
        # all four partition refusals now have their own control, not just the one that was caught.
        # A repeated census entry leaves the GROUPS duplicate-free, so the overlap check cannot catch it.
        reverse, _ = self.reverse()
        verdict = me.round_trip(self.export_obj, reverse)
        self.assertEqual(me.rollback_decision(verdict, reverse, self.plan)["decision"], "matched-restore")  # control
        original = me.SCOPED_TABLE_CENSUS
        try:
            me.SCOPED_TABLE_CENSUS = original + (original[0],)
            classified = [t for g in (me.SCOPED_WRITE_TABLES, me.SIGNAL_SCOPED_TABLES,
                                      me.DRIFT_COVERED_SCOPED_TABLES, me.SECTION_HASH_SCOPED_TABLES,
                                      me.UNMEASURED_SCOPED_TABLES) for t in g]
            self.assertEqual(len(classified), len(set(classified)))  # the overlap check cannot catch this
            self.assertEqual(set(classified), set(me.SCOPED_TABLE_CENSUS))  # nor can either membership check
            with self.assertRaisesRegex(me.MigrationRefused, "census repeats a table"):
                me.rollback_decision(verdict, reverse, self.plan)
        finally:
            me.SCOPED_TABLE_CENSUS = original
        self.assertEqual(me.rollback_decision(verdict, reverse, self.plan)["decision"], "matched-restore")

    def test_a_coverage_group_naming_a_table_outside_the_census_refuses(self):
        # The mirror of the unclassified check: a group may not invent a table the census does not hold.
        reverse, _ = self.reverse()
        verdict = me.round_trip(self.export_obj, reverse)
        self.assertEqual(me.rollback_decision(verdict, reverse, self.plan)["decision"], "matched-restore")  # control
        original = me.UNMEASURED_SCOPED_TABLES
        try:
            me.UNMEASURED_SCOPED_TABLES = original + ("rb_future.invented",)
            classified = [t for g in (me.SCOPED_WRITE_TABLES, me.SIGNAL_SCOPED_TABLES,
                                      me.DRIFT_COVERED_SCOPED_TABLES, me.SECTION_HASH_SCOPED_TABLES,
                                      me.UNMEASURED_SCOPED_TABLES) for t in g]
            self.assertEqual(len(classified), len(set(classified)))            # no overlap
            self.assertEqual(set(me.SCOPED_TABLE_CENSUS) - set(classified), set())  # nothing unclassified
            with self.assertRaisesRegex(me.MigrationRefused, "outside the deployment-scoped census"):
                me.rollback_decision(verdict, reverse, self.plan)
        finally:
            me.UNMEASURED_SCOPED_TABLES = original
        self.assertEqual(me.rollback_decision(verdict, reverse, self.plan)["decision"], "matched-restore")

    # ---- carry-forward guards in reverse_export (follow-up after integration)

    def test_reverse_export_refuses_a_deployment_the_estate_does_not_hold(self):
        """The "missing deployment" guard, migration_equality.py:545.

        Reachable without any manufactured state: reverse_export takes an arbitrary mapping and nothing
        requires apply_plan to have run, so an operator naming a deployment the estate never bootstrapped
        (or simply the wrong uuid) lands here. The fixture is a populated estate holding a DIFFERENT
        deployment, not an empty database, so a bug that refused on "no rows anywhere" could not pass.
        """
        # Sibling exclusion, asserted before the refusal: no other guard in this function can produce it.
        self.assertIs(type(MAPPING), me.DeploymentMapping)  # the mapping-type guard passes
        estate = {"rb_authority.deployments": [{"id": OTHER, "issuer": MAPPING.issuer, "audience": MAPPING.audience,
                                                "authority_generation": 1, "mapping_epoch": 0, "acl_epoch": 0,
                                                "authority_expires_at": 0, "denied": True}],
                  "rb_authority.lifecycle_checkpoints": [{"deployment_id": OTHER, "snapshot_digest": None,
                                                          "last_iat": None, "source_config_version": None,
                                                          "initialized": False}],
                  "rb_access.decisions": [], "rb_access.chain_heads": []}
        # The other deployment carries the SAME issuer and audience, so the configured-identity guard
        # would pass if the row were found: only the id distinguishes this case.
        self.assertEqual((estate["rb_authority.deployments"][0]["issuer"],
                          estate["rb_authority.deployments"][0]["audience"]), (MAPPING.issuer, MAPPING.audience))
        # The checkpoint table is NOT empty, so the missing-checkpoint guard cannot be what fires.
        self.assertTrue(estate["rb_authority.lifecycle_checkpoints"])
        self.assertEqual([r for r in estate["rb_authority.lifecycle_checkpoints"] if r["deployment_id"] == DEPLOYMENT], [])
        self.assertNotEqual(OTHER, DEPLOYMENT)

        with self.assertRaisesRegex(me.MigrationRefused, "missing deployment"):
            me.reverse_export(FakeConnection(estate), MAPPING)

        # The message fragment is unique in the module, so a sibling firing cannot satisfy this control.
        source = inspect.getsource(me)
        self.assertEqual(source.count("missing deployment"), 1, "message fragment is no longer unique")
        # And the control is not vacuous: the same estate with the deployment present does not refuse here.
        estate["rb_authority.deployments"].append({"id": DEPLOYMENT, "issuer": MAPPING.issuer,
                                                   "audience": MAPPING.audience, "authority_generation": 1,
                                                   "mapping_epoch": 0, "acl_epoch": 0,
                                                   "authority_expires_at": 0, "denied": True})
        estate["rb_authority.lifecycle_checkpoints"].append({"deployment_id": DEPLOYMENT, "snapshot_digest": None,
                                                             "last_iat": None, "source_config_version": None,
                                                             "initialized": False})
        self.assertEqual(me.reverse_export(FakeConnection(estate), MAPPING)["deployment"]["id"], DEPLOYMENT)

    def test_reverse_export_refuses_a_mapping_of_the_wrong_type(self):
        """The "mapping type" guard, migration_equality.py:541.

        Its message is NOT unique in the module, so this binds the refusal to the frame that raised
        rather than to the string: plan_import:332 carries the identical text and the accepted suite
        exercises only that one.
        """
        estate = bootstrapped()
        message, frames = refusal_frames(
            self, lambda: me.reverse_export(FakeConnection(estate), {"id": DEPLOYMENT, "issuer": ISS, "audience": AUD}))
        self.assertIn("mapping type", message)
        self.assertIn("reverse_export", frames)      # not plan_import, which carries the same text
        self.assertNotIn("plan_import", frames)
        self.assertEqual(inspect.getsource(me).count('"mapping type"'), 2)  # the fragment is genuinely ambiguous
        # Sibling exclusion: the estate is well formed, so no later guard in this function could fire.
        self.assertEqual(me.reverse_export(FakeConnection(estate), MAPPING)["deployment"]["id"], DEPLOYMENT)

    def test_reverse_export_refuses_a_deployment_whose_configured_identity_differs(self):
        """The "configured identity mismatch" guard, migration_equality.py:546.

        Also not unique: apply_plan:500 carries the identical text and is the one the accepted suite
        drills. Bound to the frame, and driven through reverse_export.
        """
        estate = bootstrapped()
        estate["rb_authority.deployments"][0]["audience"] = "someone-else"
        # Sibling exclusion, before the refusal: the mapping is well typed and both rows are present,
        # so neither the mapping-type nor the missing-deployment nor the missing-checkpoint guard applies.
        self.assertIs(type(MAPPING), me.DeploymentMapping)
        self.assertEqual([r["id"] for r in estate["rb_authority.deployments"]], [DEPLOYMENT])
        self.assertEqual([r["deployment_id"] for r in estate["rb_authority.lifecycle_checkpoints"]], [DEPLOYMENT])
        message, frames = refusal_frames(self, lambda: me.reverse_export(FakeConnection(estate), MAPPING))
        self.assertIn("configured identity mismatch", message)
        self.assertIn("reverse_export", frames)      # not apply_plan, which carries the same text
        self.assertNotIn("apply_plan", frames)
        self.assertEqual(inspect.getsource(me).count('"configured identity mismatch"'), 2)
        # Not vacuous: restoring the audience makes the same call succeed.
        estate["rb_authority.deployments"][0]["audience"] = AUD
        self.assertEqual(me.reverse_export(FakeConnection(estate), MAPPING)["deployment"]["id"], DEPLOYMENT)

    def test_a_matched_restore_is_not_consumable_as_recovery_or_cutover_acceptance(self):
        decision, _, _ = self.decide()
        self.assertEqual(decision["decision"], "matched-restore")
        acceptance = decision["acceptance"]
        self.assertIs(acceptance["recovery_verified"], False)
        self.assertIs(acceptance["cutover_acceptable"], False)
        self.assertIs(acceptance["complete"], False)
        self.assertIn("does NOT mean nothing was written", acceptance["means"])
        self.assertIn("NOT cutover acceptance", acceptance["means"])
        # The stated fraction is computed from the constants, and it is strictly a fraction, never all.
        measured, total = acceptance["measured_of_scoped_tables"]
        scoped, _ = schema_census()
        self.assertEqual(total, len(scoped))
        self.assertLess(measured, total)
        self.assertEqual(measured, len(decision["coverage"]["measured"]["counted"])
                         + len(decision["coverage"]["measured"]["deployment_drift"]))
        # No key anywhere in the verdict asserts a positive acceptance.
        self.assertNotIn("verified", json.dumps(decision).replace("recovery_verified", ""))

    def test_a_reverse_export_missing_a_measured_counter_refuses_at_the_seam(self):
        reverse, _ = self.reverse()
        verdict = me.round_trip(self.export_obj, reverse)
        starved = json.loads(json.dumps(reverse))
        del starved["post_import_writes"]["scoped"]["rb_model.chunks"]
        starved["evidence_digest"] = me.digest_of({"deployment": starved["deployment"],
                                                   "post_import_writes": starved["post_import_writes"]})
        starved["digest"] = me.digest_of({"sections": starved["section_hashes"], "evidence": starved["evidence_digest"]})
        rebound = dict(verdict, reverse_digest=starved["digest"])
        with self.assertRaisesRegex(me.MigrationRefused, "did not count the measured scoped set"):
            me.rollback_decision(rebound, starved, self.plan)


if __name__ == "__main__":
    unittest.main()
