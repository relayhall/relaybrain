#!/usr/bin/env python3
"""Mutation proof for slice S4 and the act B pieces: the vault importer, its parity check (with the access element,
design 4.2 item 4), migration 0033's guards, the alias get for old `kf:` refs (design 4.6), and the owner-only rule
for imported private objects (owner ruling E1439 (1), migration 0034, foundation/postgres/owner_only.py): the check
dropped, imported objects marked native (the store functions and the parity reader's statement), and each read path
left unguarded in turn.

Python mutants replace one exact anchor (it must occur once) in a COPY of the tree (src/ and tests/ under a temporary
directory) and run the named tests there; the tracked files are never edited. SQL mutants are one 0033 function with
one guard removed (scripts/sql_mutant.mutate_latest; 0033's and 0034's functions), handed to the live suite in RB_TEST_SQL_MUTANT; tests/support/
pg_live.OperatorDatabase applies it after the runner built and verified the disposable database. A control run comes
first: every named test passes unmutated, with no skip. The SQL mutants need RB_TEST_PG_DSN (a disposable PostgreSQL
16 + pgvector); without it they are reported as not run and the proof fails unless --unit-only is given. A Python
mutant's live tests (modules named *_live) run only with RB_TEST_PG_DSN; its unit tests always run.

A mutant counts as killed only when EVERY test named for it is reported FAIL or ERROR by unittest (or its class's
setUpClass errors), not merely when the run's exit code is non-zero; the output lists, per mutant, the named tests
that failed.

Usage: python scripts/vault_import_mutation_proof.py [--unit-only] [--only ID[,ID...]]
Exit 0 only when the control is green and every mutant is red on every test named for it.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import sql_mutant  # noqa: E402

PARITY, IMPORTER = "src/relaybrain/vault_parity.py", "src/relaybrain/vault_import.py"
NATIVE, ALIAS = "src/relaybrain/foundation/postgres/native.py", "src/relaybrain/foundation/postgres/import_alias.py"
P, I, LIVE = "test_vault_parity.ParityTests.", "test_vault_import.", "test_vault_import_live.VaultImportLive."
AU, AL, XL = "test_import_alias.", "test_import_alias_live.ImportAliasLive.", "test_vault_actb_live.ActBLive."
OWNER_ONLY, NOTES_DOOR = "src/relaybrain/foundation/postgres/owner_only.py", "src/relaybrain/foundation/postgres/notes_adapter.py"
STATS = "src/relaybrain/stats_door.py"
OL, OU = "test_import_owner_only_live.OwnerOnlyLive.", "test_owner_only."
O_GET = OL + "test_get_the_owner_reads_every_imported_object_and_every_other_reader_gets_the_unknown_id_answer"
O_ALIAS = OL + "test_the_alias_get_of_the_old_kf_ref_is_owner_only_too"
O_SEARCH = OL + "test_search_never_returns_an_imported_object_to_another_reader"
O_LINKS = OL + "test_links_from_an_imported_note_answer_the_unknown_id_answer"
O_BACK = OL + "test_backlinks_never_name_an_imported_note_to_another_reader"
O_LIST = OL + "test_list_rows_and_clusters_never_name_an_imported_object_to_another_reader"
O_EDGES = OL + "test_edges_never_name_an_imported_note_to_another_reader"
O_WALK = OL + "test_the_neighbourhood_never_walks_to_or_through_an_imported_note_of_another_reader"
O_STATS = OL + "test_own_statistics_count_nothing_of_a_compartment_holding_imported_objects_of_another_owner"
P_KEEPS = P + "test_access_a_personal_consent_keeps_the_imported_private_items_owner_only"
P_WIDENS = P + "test_access_a_store_without_the_owner_only_rule_widens_under_a_consent"
X_CONSENT = XL + "test_a_personal_consent_keeps_the_owner_only_items_and_the_access_element_passes"
SQL = "SQL"

MUTANTS = [
    # the parity check
    ("P1-counts-always-pass", PARITY,
     "    counts_ok = not missing and not extra and not moved and all(r[\"fabric\"] == r[\"native\"] for r in by_comp.values())",
     "    counts_ok = True", [P + "test_a_missing_note_fails_counts", P + "test_an_extra_map_row_fails_counts"]),
    ("P2-content-not-compared", PARITY,
     "        if hashlib.sha256(body.encode(\"utf-8\")).hexdigest() != fabric_sha[kf_ref]:",
     "        if False:", [P + "test_one_changed_byte_fails_content", P + "test_a_fabric_change_after_the_import_fails_content"]),
    ("P3-links-not-compared", PARITY, "        if have != want:\n            link_bad.append(kf_ref)",
     "        if False:\n            link_bad.append(kf_ref)",
     [P + "test_a_link_row_to_the_wrong_note_fails_links", P + "test_a_dropped_link_conversion_fails_links_only"]),
    ("P4-attachment-bytes-not-compared", PARITY, " or doc[\"sha256\"] != meta[\"sha256\"] \\\n", " \\\n",
     [P + "test_a_fabric_attachment_change_fails_attachments"]),
    ("P5-extra-rows-ignored", PARITY, "        extra.append(kf_ref)", "        pass",
     [P + "test_an_extra_map_row_fails_counts"]),
    ("P6-result-reads-one-element", PARITY,
     "    result = \"PASS\" if all(elements[e][\"status\"] == \"PASS\" for e in ELEMENTS) else \"FAIL\"",
     "    result = \"PASS\" if elements[\"counts\"][\"status\"] == \"PASS\" else \"FAIL\"",
     [P + "test_one_changed_byte_fails_content", P + "test_an_attachment_with_other_bytes_fails_attachments"]),
    ("P7-g1-hold-not-checked", PARITY,
     "                or doc[\"review_paused\"] != (not meta[\"owner_only\"] and not doc[\"media_type\"].startswith(\"text/\")):",
     "                or False:", [P + "test_an_attachment_without_its_g1_hold_fails_attachments"]),
    ("P8-compartment-not-compared", PARITY, "        if state[\"compartment_id\"] != cid:\n            moved.append(kf_ref)",
     "        if False:\n            moved.append(kf_ref)", [P + "test_a_note_in_another_compartment_fails_counts"]),
    ("P9-exclusions-not-subtracted", PARITY, "        if where is None or kf_ref in listed:", "        if where is None:",
     [P + "test_a_listed_exclusion_is_subtracted_and_counted"]),
    # the importer
    ("I1-200-link-cap-removed", IMPORTER, "    if len(resolved) > MAX_LINKS:", "    if False:",
     [I + "ImportTests.test_more_than_two_hundred_links_are_refused_and_listed_never_truncated"]),
    ("I2-transport-not-read-only", IMPORTER, "        ok = method == \"GET\" and target.startswith(READ_TARGETS)",
     "        ok = True", [I + "ImportTests.test_the_read_only_transport_refuses_every_other_call"]),
    ("I3-tombstones-imported", IMPORTER, "        if node.get(\"tombstoned\") is True or node.get(\"retracted\") is True:\n            report.exclude(",
     "        if False:\n            report.exclude(", [I + "ImportTests.test_exclusions_are_listed_by_kf_ref"]),
    ("I4-g1-hold-dropped", IMPORTER, "        review_paused = binary and not att[\"owner_only\"]", "        review_paused = False",
     [I + "ImportTests.test_attachments_become_documents_with_the_g1_hold"]),
    ("I5-code-links-resolved", IMPORTER, "        if is_code:\n            continue\n        for raw in", "        for raw in",
     [I + "ImportTests.test_pass_two_writes_governed_links_and_leaves_code_and_unresolved_links_as_text"]),
    ("I6-no-session-check", IMPORTER, "        if store.session is None and not native_dates:", "        if False:",
     [I + "ImportTests.test_no_session_refuses_to_write"]),
    # migration 0033 (live)
    ("S1-ref-map-any-writer", SQL,
     " IF current_user<>'relaybrain_governor' THEN\n  RAISE EXCEPTION 'the ref map is written by the governor only'",
     " IF false THEN\n  RAISE EXCEPTION 'the ref map is written by the governor only'",
     [LIVE + "test_only_the_governor_writes_the_ref_map"]),
    ("S2-ref-map-delete", SQL, " IF TG_OP='DELETE' THEN\n  RAISE EXCEPTION 'ref map rows are never deleted'",
     " IF TG_OP='DELETE' THEN\n  RETURN OLD;\n  RAISE EXCEPTION 'ref map rows are never deleted'",
     [LIVE + "test_ref_map_rows_are_never_deleted_and_keep_their_identity"]),
    ("S3-ref-map-identity", SQL,
     " IF TG_OP='UPDATE' AND ROW(NEW.deployment_id,NEW.kf_ref,NEW.note_ref,NEW.target_kind,NEW.kf_category,NEW.imported_at)",
     " IF false AND ROW(NEW.deployment_id,NEW.kf_ref,NEW.note_ref,NEW.target_kind,NEW.kf_category,NEW.imported_at)",
     [LIVE + "test_ref_map_rows_are_never_deleted_and_keep_their_identity"]),
    ("S4-dates-outside-a-session", SQL,
     " IF rb_import.open_session_id(NEW.deployment_id) IS NOT NULL THEN\n  IF NEW.created_at>v_now OR NEW.updated_at>v_now",
     " IF true THEN\n  IF NEW.created_at>v_now OR NEW.updated_at>v_now",
     [LIVE + "test_outside_a_session_the_clock_decides_the_dates"]),
    ("S5-future-dates", SQL, "  IF NEW.created_at>v_now OR NEW.updated_at>v_now THEN", "  IF false THEN",
     [LIVE + "test_a_date_later_than_the_clock_is_refused_inside_a_session"]),
    ("S6-mapped-ref-unbound", SQL,
     " IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(\n  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user\n  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)\n THEN RAISE EXCEPTION 'import map binding'",
     " IF false\n THEN RAISE EXCEPTION 'import map binding'", [LIVE + "test_mapped_ref_answers_the_bound_native_login_only"]),
    ("S7-agreement-version", SQL, " IF NEW.native_version>h.publication_version THEN", " IF false THEN",
     [LIVE + "test_a_ref_map_row_agrees_with_its_native_head"]),
    ("S8-closed-session-reopens", SQL, " IF OLD.closed_at IS NOT NULL THEN\n  RAISE EXCEPTION 'a closed import session never changes'",
     " IF false THEN\n  RAISE EXCEPTION 'a closed import session never changes'",
     [LIVE + "test_sessions_are_the_migration_owners"]),
    # act B N1: the alias get for old kf: refs (design 4.6)
    ("A1-alias-never-engages", NATIVE,
     "        if not (import_alias.wanted(reference) and self._store_for(reference) is None):",
     "        if True:",
     [AU + "SourceTests.test_a_kf_ref_no_driver_serves_is_answered_by_its_mapped_native_object",
      AL + "test_a_mapped_shared_note_answers_its_native_bytes_under_the_old_category"]),
    ("A2-native-category-stated", NATIVE, "        return head, data, None, alias.kf_category",
     "        return head, data, None, head.category",
     [AU + "SourceTests.test_a_kf_ref_no_driver_serves_is_answered_by_its_mapped_native_object",
      AL + "test_a_mapped_shared_note_answers_its_native_bytes_under_the_old_category",
      AL + "test_a_text_attachment_answers_its_original_bytes"]),
    ("A3-pinned-filter-not-checked", NATIVE,
     "        if alias is None or (\"categories\" in f and alias.kf_category not in f[\"categories\"]):",
     "        if alias is None:",
     [AU + "SourceTests.test_the_pinned_filter_is_checked_against_the_old_category_and_dropped_for_the_native_read",
      AL + "test_a_pinned_filter_naming_the_old_category_passes_the_final_recheck"]),
    ("A4-final-recheck-not-narrowed", NATIVE, "        if owner.attempt is not None and owner.attempt.categories:",
     "        if False:",
     [AU + "SourceTests.test_the_pinned_filter_is_checked_against_the_old_category_and_dropped_for_the_native_read",
      AL + "test_a_pinned_filter_naming_the_old_category_passes_the_final_recheck"]),
    ("A5-alias-while-a-driver-serves", NATIVE,
     "        if not (import_alias.wanted(reference) and self._store_for(reference) is None):",
     "        if not import_alias.wanted(reference):",
     [AU + "SourceTests.test_while_a_driver_serves_kf_refs_the_alias_never_engages"]),
    ("A6-head-kind-not-checked", NATIVE, "        if not import_alias.head_agrees(alias, head.category):",
     "        if False:", [AU + "SourceTests.test_refusals"]),
    ("A7-map-read-unbound", ALIAS, "    if repository is not None:\n        rows = _rows(cursor, MAPPED_SQL",
     "    if False:\n        rows = _rows(cursor, MAPPED_SQL",
     [AU + "LookupTests.test_capability_mode_reads_the_bound_definer",
      AL + "test_the_map_is_read_through_the_bound_definer_only"]),
    ("A8-inconsistent-row-accepted", ALIAS,
     "    if kind == \"note\" and native.startswith(\"note/\") and category != ATTACHMENT_CATEGORY:",
     "    if True:", [AU + "LookupTests.test_malformed_or_inconsistent_rows_are_no_alias"]),
    ("A9-request-filter-not-widened", NATIVE,
     "            return import_alias.ALIAS_CATEGORIES\n        return frozenset()",
     "            return frozenset()\n        return frozenset()",
     [AU + "SourceTests.test_the_request_filter_admits_the_old_categories_only_for_such_a_get",
      AL + "test_a_pinned_filter_naming_the_old_category_passes_the_final_recheck"]),
    # act B N5: the parity check's access element (design 4.2 item 4)
    ("X1-owner-only-ignored", PARITY, "        before = item_readers(compartments, cid, owner_only[kf_ref])",
     "        before = item_readers(compartments, cid, False)",
     [P_KEEPS, X_CONSENT]),
    ("X2-access-always-passes", PARITY,
     "    return {\"status\": \"PASS\" if not mismatched else \"FAIL\", \"items\": len(items),",
     "    return {\"status\": \"PASS\", \"items\": len(items),",
     [P_WIDENS, P + "test_access_a_retired_native_note_fails"]),
    ("X3-result-ignores-access", PARITY,
     "ELEMENTS = (\"counts\", \"content\", \"links\", \"attachments\", \"access\")",
     "ELEMENTS = (\"counts\", \"content\", \"links\", \"attachments\")",
     [P_WIDENS]),
    ("X4-native-side-reads-the-fabric-compartment", PARITY,
     "        after = (item_readers(compartments, state[\"compartment_id\"], native_ref.get(kf_ref) in native_owner_only)",
     "        after = (item_readers(compartments, cid, native_ref.get(kf_ref) in native_owner_only)",
     [P + "test_access_a_note_readable_by_other_principals_after_the_cut_fails"]),
    ("X5-base-everyone-dropped", PARITY,
     "    readers = frozenset(row[\"readers\"]) | (frozenset((EVERYONE,)) if row[\"kind\"] == \"base\" else frozenset())",
     "    readers = frozenset(row[\"readers\"])",
     [P + "test_access_a_clean_import_has_equal_readers_per_item_and_per_account",
      P + "test_access_the_item_reader_rule",
      XL + "test_parity_passes_with_the_access_element_and_agrees_with_the_real_scope"]),
    ("X6-g1-hold-counted-as-mismatch", PARITY,
     "        if live and doc[\"review_paused\"] and not meta[\"owner_only\"] and not doc[\"media_type\"].startswith(\"text/\"):",
     "        if False:",
     [P + "test_access_a_clean_import_has_equal_readers_per_item_and_per_account",
      XL + "test_parity_passes_with_the_access_element_and_agrees_with_the_real_scope"]),
    ("X7-inactive-compartment-reads", PARITY, "    if row is None or row[\"state\"] != \"active\":",
     "    if row is None:", [P + "test_access_the_item_reader_rule"]),
    ("X8-inactive-principal-reads", PARITY,
     "\" AND g.operation='read' AND ((g.subject_type='user' AND EXISTS(SELECT 1 FROM rb_authority.principal_bindings\"\n"
     "            \" p WHERE p.deployment_id=c.deployment_id AND p.principal_id=g.subject_id AND p.active))\"",
     "\" AND g.operation='read' AND ((g.subject_type='user' AND EXISTS(SELECT 1 FROM rb_authority.principal_bindings\"\n"
     "            \" p WHERE p.deployment_id=c.deployment_id AND p.principal_id=g.subject_id))\"",
     [XL + "test_a_consent_to_an_inactive_account_widens_nothing"]),
    # owner ruling E1439 (1): imported private objects stay owner-only on every native read path
    # (1) the owner-only check dropped
    ("O1-owner-only-check-dropped", OWNER_ONLY,
     "        hidden.update(_value(r, 0, \"ref\") for r in rows if str(_value(r, 1, \"compartment_id\")) not in owned)",
     "        pass",
     [OU + "OwnerOnlyHelperTests.test_an_imported_object_of_another_personal_compartment_is_hidden_in_both_modes",
      O_GET, O_ALIAS, O_SEARCH, O_LINKS, O_BACK, O_LIST, O_EDGES]),
    ("O2-owner-only-compartments-dropped", OWNER_ONLY,
     "        hidden.update(str(_value(r, 0, \"compartment_id\")) for r in rows)", "        pass",
     [OU + "OwnerOnlyHelperTests.test_hidden_compartments_never_include_an_owned_one", O_LIST, O_WALK, O_STATS]),
    ("O3-owner-is-anyone", OWNER_ONLY, "    owned = getattr(scope, \"owned_compartment_ids\", None)",
     "    owned = getattr(scope, \"compartment_ids\", None)",
     [OU + "OwnerOnlyHelperTests.test_is_hidden_uses_the_scope_owned_compartments",
      O_GET, O_ALIAS, O_SEARCH, O_LINKS, O_BACK, O_LIST, O_EDGES, O_WALK, O_STATS]),
    # (2) imported objects marked native: the store functions (live) and the parity reader's direct statement
    ("O9-missing-rule-fails-open", OWNER_ONLY,
     "        raise StoreUnavailable(\"owner-only rule unavailable\")", "        return False",
     [OU + "OwnerOnlyHelperTests.test_a_provisioned_import_map_without_the_rule_fails_closed",
      OL + "test_a_store_with_the_import_map_but_without_the_rule_fails_closed"]),
    ("O4-imported-refs-marked-native", SQL, " WHERE c.kind='personal';", " WHERE false;",
     [O_GET, O_ALIAS, O_SEARCH, O_LINKS, O_BACK, O_LIST, O_EDGES, X_CONSENT]),
    ("O5-imported-compartments-marked-native", SQL,
     "  AND EXISTS(SELECT 1 FROM rb_publication.heads h\n             JOIN rb_import.ref_map m",
     "  AND false AND EXISTS(SELECT 1 FROM rb_publication.heads h\n             JOIN rb_import.ref_map m",
     [O_LIST, O_WALK, O_STATS]),
    ("O6-owner-only-refs-unbound", SQL,
     " THEN RAISE EXCEPTION 'import owner-only binding' USING ERRCODE='42501'; END IF;\n IF p_refs IS NULL",
     " THEN NULL; END IF;\n IF p_refs IS NULL",
     [OL + "test_the_store_functions_answer_the_bound_native_login_only"]),
    ("O7-parity-reader-marks-native", PARITY,
     "            out.update(r[\"ref\"] for r in self._read(owner_only.REFS_DIRECT_SQL,",
     "            out.update(r[\"ref\"] for r in self._read(owner_only.REFS_DIRECT_SQL.replace(\"'personal'\", \"'none'\"),",
     [X_CONSENT]),
    ("O8-parity-ignores-the-store", PARITY,
     "        after = (item_readers(compartments, state[\"compartment_id\"], native_ref.get(kf_ref) in native_owner_only)",
     "        after = (item_readers(compartments, state[\"compartment_id\"], False)",
     [P_KEEPS, X_CONSENT]),
    # (3) one read path left unguarded, each in turn
    ("U1-native-head-unguarded", NATIVE,
     "                if head is not None and owner_only.is_hidden(cur, self.deployment.id, self._owner_only_chain(), head, scope):",
     "                if False:", [O_SEARCH]),       # get and a neighbourhood start keep final_access's re-check
    ("U9-get-path-unguarded", OWNER_ONLY,
     "    return bool(hidden_refs(cursor, deployment, chain, ((head.reference, head.compartment),), owned_of(scope)))",
     "    return False", [O_GET, O_ALIAS, O_SEARCH, O_WALK]),     # the native head AND the final re-check
    ("U2-notes-start-unguarded", NOTES_DOOR,
     "        if owner_only.hidden_refs(conn, self.deployment, self.chain, ((row[\"ref\"], row[\"compartment_id\"]),), owned):",
     "        if False:", [O_LINKS]),
    ("U3-notes-rows-unguarded", NOTES_DOOR, "            out.extend(x for x in rows if x[\"ref\"] not in hidden)",
     "            out.extend(rows)", [O_BACK, O_LIST]),
    ("U4-edges-unguarded", NOTES_DOOR,
     "            return [x for x in rows if x[\"from_ref\"] not in hidden and x[\"to_ref\"] not in hidden]",
     "            return rows", [O_EDGES]),
    ("U5-clusters-unguarded", NOTES_DOOR, "                    agg = [c for c in cids if c not in hidden]",
     "                    agg = cids", [O_LIST]),
    ("U6-walk-unguarded", NATIVE,
     "                walk_ids = [cid for cid in scope.compartment_ids if str(cid) not in hidden]",
     "                walk_ids = list(scope.compartment_ids)", [O_WALK]),
    ("U7-own-stats-unguarded", STATS, "        return [c for c in cids if c not in hidden]", "        return cids",
     [O_STATS]),
    ("U8-importer-writes-unguarded", IMPORTER, "        if not store.read_guard_ready():", "        if False:",
     [OU + "ImporterPreconditionTests.test_the_importer_refuses_to_write_while_the_read_path_cannot_apply_the_rule"]),
]


def is_live(test):
    return test.split(".", 1)[0].endswith("_live")


def named_failures(stderr, tests):
    """The named tests unittest reported as failed: its failure section heads each one `FAIL: <method> (<id>)` or
    `ERROR: <method> (<id>)` (whatever the verbose line looked like); a setUpClass error fails every test of its
    class."""
    failed = set()
    for test in tests:
        module_class, method = test.rsplit(".", 1)
        if any(line.startswith(("FAIL: %s (%s)" % (method, test), "ERROR: %s (%s)" % (method, test)))
               for line in stderr.splitlines()) or "ERROR: setUpClass (%s)" % module_class in stderr:
            failed.add(test)
    return failed


def run(tree, tests, extra_env=None):
    # No bytecode cache: two mutants of one file with the same size written within one mtime second would otherwise
    # run the first mutant's cached .pyc for the second (CPython checks source size and mtime only).
    env = {"PYTHONPATH": "%s:%s" % (tree / "src", tree / "tests"), "PATH": "/usr/local/bin:/usr/bin:/bin",
           "TMPDIR": os.environ.get("TMPDIR", "/tmp"), "PYTHONDONTWRITEBYTECODE": "1"}
    for key in ("RB_TEST_PG_DSN", "RB_TEST_PG_SERVICE_HOST"):
        if key in os.environ:
            env[key] = os.environ[key]
    env.update(extra_env or {})
    res = subprocess.run([sys.executable, "-m", "unittest", "-v", *tests], cwd=str(tree), env=env, capture_output=True,
                         text=True, timeout=1800, stdin=subprocess.DEVNULL)
    skipped = "skipped" in res.stderr.splitlines()[-1] if res.stderr.strip() else False
    return res.returncode, skipped, res.stderr


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--unit-only", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args(argv)
    chosen = [m for m in MUTANTS if not args.only or m[0] in args.only.split(",")]
    live = bool(os.environ.get("RB_TEST_PG_DSN"))
    if args.unit_only:
        chosen = [m for m in chosen if m[1] != SQL]
    chosen = [(mid, target, anchor, repl, [t for t in tests if live or target == SQL or not is_live(t)])
              for mid, target, anchor, repl, tests in chosen]
    work = Path(tempfile.mkdtemp(prefix="rb-s4-mutants-"))
    results, ok = [], True
    try:
        tree = work / "tree"
        caches = shutil.ignore_patterns("__pycache__", "*.pyc")
        shutil.copytree(ROOT / "src", tree / "src", ignore=caches)
        shutil.copytree(ROOT / "tests", tree / "tests", ignore=caches)
        shutil.copytree(ROOT / "deployment", tree / "deployment", ignore=caches)
        control_tests = sorted({t for m in chosen for t in m[4] if m[1] != SQL or live})
        rc, skipped, tail = run(tree, control_tests)
        if rc != 0 or skipped:
            print("CONTROL FAILED or skipped\n" + tail[-2000:])
            return 1
        for mid, target, anchor, replacement, tests in chosen:
            if target == SQL:
                if not live:
                    results.append({"id": mid, "killed": None, "note": "not run: RB_TEST_PG_DSN unset"})
                    ok = False
                    continue
                sql, _sources = sql_mutant.mutate_latest([(anchor, replacement)])
                mutant = work / (mid + ".sql")
                mutant.write_text(sql, encoding="utf-8", newline="\n")
                rc, _s, tail = run(tree, tests, {"RB_TEST_SQL_MUTANT": str(mutant)})
            else:
                path = tree / target
                original = path.read_text("utf-8")
                if original.count(anchor) != 1:
                    raise SystemExit("%s: anchor not found exactly once" % mid)
                path.write_text(original.replace(anchor, replacement, 1), encoding="utf-8", newline="\n")
                try:
                    rc, _s, tail = run(tree, tests)
                finally:
                    path.write_text(original, encoding="utf-8", newline="\n")
            failed = named_failures(tail, tests)
            killed = rc != 0 and failed == set(tests)
            ok &= killed
            results.append({"id": mid, "killed": killed, "tests": tests, "named_failed": sorted(failed)})
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(json.dumps({"mutants": results, "passed": ok}, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
