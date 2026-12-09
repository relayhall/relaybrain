"""Mutation proof for default store N4 (the Governor's native write target): every new guard, removed alone, turns the
tests named for it red.

Each Python mutant replaces one exact anchor (it must occur once) in a COPY of the tree's src/ and runs the named tests
against that copy; each SQL mutant writes a copy of the registered migration sql/0019_governor.sql with one guard
removed and names it in RB_TEST_GOVERNOR_PROPOSAL (tests/test_governor_native_live.py applies it as plain SQL instead of
letting the runner apply the registered file).
The tracked files are never edited. A control run first: every named test passes unmutated, with no skip. The live
tests need RB_TEST_PG_DSN (a disposable PostgreSQL 16 + pgvector, tests/support/pg_live.py).

Usage: python scripts/governor_native_mutation_proof.py [--only ID[,ID...]]
Exit 0 only when the control is green and every mutant is red on every test named for it.
"""
import argparse, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE, GOV = "src/relaybrain/governor_native.py", "src/relaybrain/governor.py"
LIVE, UNIT = "test_governor_native_live.NativeTargetLive.", "test_governor_native."
# S2 (stand-alone design v0.2 G1): the split's document posture carried into the native target
SPLITU = "test_governor_split.GovernorSplitUnitTests."
SQL = "SQL"

M6_LEAD = '        except Refusal:\n            raise\n        except AuditUnavailable:\n            raise Refusal("unavailable") from None\n        except Exception as error:\n            code = sqlstate(error)\n            if code in ERASURE_STATES:\n                raise Refusal("target_not_writable") from None\n'
M29_LEAD = '        if store_cid is None:\n            raise Refusal("target_not_writable")\n'
MUTANTS = [
    ("M1", NATIVE, "        if user != role:     # N6", "        if False:     # N6", [LIVE + "test_each_login_file_must_hold_its_own_login"]),
    ("M2", NATIVE, "    if Path(write) == Path(read):", "    if False:", [UNIT + "Settings.test_the_write_credential_is_never_the_read_credential"]),
    ("M3", GOV, '            if getattr(driver, "credential_file", None) in (self.native.write_file, self.native.credential_file):',
     "            if False:", [UNIT + "Settings.test_the_write_credential_is_never_the_read_credential"]),
    ("M4", GOV, '        if target.kind != "personal" and governor_native.egress_hit(', "        if False and governor_native.egress_hit(",
     [LIVE + "test_parity_egress_blocked_at_commit_except_for_personal_notes"]),
    ("M5", NATIVE, "                if total >= self.daily_total:", "                if False:", [LIVE + "test_parity_daily_relay_cap"]),
    # the note commit's arm (DD-2's document commit has an identical one), named by the handlers before it
    ("M6", NATIVE, M6_LEAD + '            if code == "23505":\n                raise Refusal("revision_conflict") from None',
     M6_LEAD + '            if False:\n                raise Refusal("revision_conflict") from None',
     [LIVE + "test_a_ref_collision_on_capture_is_a_revision_conflict"]),
    ("M7", NATIVE, '" AND publication_version=%s AND content_sha256=%s RETURNING publication_version"',
     '" AND publication_version=publication_version+0*%s AND content_sha256=content_sha256||left(%s,0) RETURNING publication_version"',
     [LIVE + "test_an_update_is_a_compare_and_set_and_keeps_the_stored_date"]),
    ("M8", GOV, '            if head["content_sha256"] != expected:        # parity cas_conflict', "            if False:        # parity cas_conflict",
     [LIVE + "test_an_update_is_a_compare_and_set_and_keeps_the_stored_date"]),
    ("M9", GOV, '            if head["owner_account"] != account:          # parity not_own_note', "            if False:          # parity not_own_note",
     [LIVE + "test_only_the_owner_updates_a_note"]),
    ("M10", GOV, '        if head["erasure_requested"]:\n            raise Refusal("target_not_writable")\n        with self._control_conn() as c:\n            cid = self._relay_cid(c, head)\n            target',
     '        if False:\n            raise Refusal("target_not_writable")\n        with self._control_conn() as c:\n            cid = self._relay_cid(c, head)\n            target',
     [LIVE + "test_an_erased_note_is_never_written_again"]),
    ("M11", NATIVE, 'ERASURE_STATES = ("23514", "55000", "55006")', "ERASURE_STATES = ()",
     [LIVE + "test_a_commit_while_an_erasure_is_open_is_refused"]),
    ("M12", GOV, '                and data is not None and hashlib.sha256(data).hexdigest() == p["content_sha256"]', "                and True",
     [LIVE + "test_a_failed_read_back_is_commit_unverified_and_the_write_stands"]),
    ("M13", GOV, '                return self._native_answer(p, json.loads(p["result_json"]), claims, ev, deadline)',
     '                return json.loads(p["result_json"])', [LIVE + "test_a_repeated_commit_re_verifies_the_stored_note"]),
    ("M14", NATIVE, '" AND id=%s FOR UPDATE"', '" AND id=%s"', [LIVE + "test_one_hundred_commits_of_one_proposal_write_once"]),
    ("M15", NATIVE, '                if row["status"] == "committed":\n                    return "committed", row["result_json"]',
     '                if False:\n                    return "committed", row["result_json"]', [LIVE + "test_one_hundred_commits_of_one_proposal_write_once"]),
    ("M22", GOV, '            if current is not None and current["status"] == "committed":', "            if False:",
     [LIVE + "test_a_commit_that_read_the_proposal_open_answers_the_write_another_commit_made"]),
    ("M16", NATIVE, '" RETURNING jti", (dep, jti, exp)).fetchone() is not None', '" RETURNING jti", (dep, jti, exp)).fetchone() is not None or True',
     [LIVE + "test_a_replayed_write_assertion_is_refused"]),
    ("M17", GOV, '        if cid is None or cid != item["compartment"] or row is None:', "        if cid is None or row is None:",
     [LIVE + "test_a_basis_note_must_be_readable_in_its_declared_compartment"]),
    ("M18", GOV, '        if not self._stamps_ok(rendered, target, account, task):\n            raise Refusal("internal_error")\n        raw = rendered.encode',
     '        if False:\n            raise Refusal("internal_error")\n        raw = rendered.encode', [LIVE + "test_a_note_rendered_without_its_stamps_is_refused"]),
    ("M19", GOV, '            target = self._as_target(self._compartment(c, cid), account) if cid == rev["compartment"] else None',
     "            target = self._as_target(self._compartment(c, cid), account) if True else None",
     [LIVE + "test_an_update_names_the_stored_notes_compartment"]),
    ("M20", GOV, '        if store_cid is None:\n            raise Refusal("target_not_writable")', '        if False:\n            raise Refusal("target_not_writable")',
     [LIVE + "test_parity_project_unmapped_and_an_inactive_store_compartment"]),
    ("M21", GOV, ' and not head["tombstoned"]\n                and not head["erasure_requested"] and head["kind"] == "docs"',
     '\n                and head["kind"] == "docs"', [LIVE + "test_a_retired_note_no_longer_reads_back_as_committed"]),
    ("M23", NATIVE, '                connection.execute(CAP_LOCK_SQL, ("rb_governor.daily/%s/%d" % (dep, day),))', "                pass",
     [LIVE + "test_the_daily_relay_cap_holds_under_concurrent_commits",
      LIVE + "test_the_per_account_daily_cap_holds_under_concurrent_commits"]),
    ("M24", NATIVE, "                if mine >= account_limit:", "                if 0 >= account_limit:",
     [LIVE + "test_the_per_account_daily_cap_holds_under_concurrent_commits"]),
    ("M25", NATIVE, '                if now_cid is None or str(now_cid) != p["store_compartment"]:', "                if False:",
     [LIVE + "test_a_store_compartment_disabled_after_propose_refuses_the_commit"]),
    ("M26", GOV, '        if head is None or head["tombstoned"] or head["erasure_requested"]:', "        if head is None:",
     [LIVE + "test_a_retired_basis_note_is_unreadable"]),
    ("M27", GOV, '                and admits(scope, _OwnerOnly((cid,), target.kind == "personal")))', "                and True)",
     [LIVE + "test_the_read_back_checks_the_callers_current_relay_scope"]),
    ("M28", GOV, "MAX_CONTENT_BYTES = 262144        # E499(2): 256 KiB note body limit (amends RB-11 32 KiB)",
     "MAX_CONTENT_BYTES = 32768         # E499(2): 256 KiB note body limit (amends RB-11 32 KiB)",
     [LIVE + "test_d2_256_kib_note_body_round_trips_through_the_door"]),
    # the note propose's stamp (DD-2's document commit has an identical line), named by the refusal before it
    ("M29", GOV, M29_LEAD + '        authority = "human-authored" if claims.get("via") == "session" else "agent-derived"',
     M29_LEAD + '        authority = "agent-derived"',
     [LIVE + "test_d2_via_claim_stamps_authority"]),
    ("M30", NATIVE, '"publication_version=publication_version+1,tombstoned=%s WHERE deployment_id=%s AND ref=%s"',
     '"publication_version=publication_version+1,tombstoned=(false AND %s) WHERE deployment_id=%s AND ref=%s"',
     [LIVE + "test_d2_retire_is_an_own_note_update_that_tombstones_and_keeps_revisions"]),
    ("M31", GOV, '        if "rb:link/" in content:\n            raise Refusal("content_invalid")',
     '        if False:\n            raise Refusal("content_invalid")',
     [LIVE + "test_d2_links_tokens_digest_refusals_and_neighbourhood"]),
    ("M32", GOV, '        if not cid or row is None or cid != item["compartment"]:\n            raise Refusal("link_not_readable")',
     '        if not cid or row is None:\n            raise Refusal("link_not_readable")',
     [LIVE + "test_d2_links_tokens_digest_refusals_and_neighbourhood"]),
    ("M33", GOV, "                    link_cids.append(cid)",
     "                    pass",
     [LIVE + "test_d2_links_tokens_digest_refusals_and_neighbourhood"]),
    ("M34", GOV, "                cited_rev = ver",
     "                pass",
     [LIVE + "test_d2_links_tokens_digest_refusals_and_neighbourhood"]),
    ("M35", NATIVE, "                if not retire:\n                    for link in links:",
     "                if False:\n                    for link in links:",
     [LIVE + "test_d2_links_tokens_digest_refusals_and_neighbourhood"]),
    ("M36", GOV, '        if stored_fp != req_fp:\n            raise Refusal("content_invalid")',
     '        if False:\n            raise Refusal("content_invalid")',
     [LIVE + "test_d2_nonce_deduplicates_per_account_within_ttl"]),
    # B2 (E787 re-review): the note-link read scope and the retired / erasure-requested target, each alone.
    ("M37", GOV, '        if not admits(scope, _OwnerOnly((cid,), row[1] == "personal")):\n            raise Refusal("link_not_readable")',
     '        if False:\n            raise Refusal("link_not_readable")',
     [LIVE + "test_d2_a_note_link_outside_the_callers_read_scope_is_not_readable"]),
    ("M38", GOV, '        if not head or head["tombstoned"] or head["erasure_requested"]:\n            raise Refusal("link_not_readable")',
     '        if not head or head["erasure_requested"]:\n            raise Refusal("link_not_readable")',
     [LIVE + "test_d2_a_link_to_a_retired_note_is_not_readable"]),
    ("M39", GOV, '        if not head or head["tombstoned"] or head["erasure_requested"]:\n            raise Refusal("link_not_readable")',
     '        if not head or head["tombstoned"]:\n            raise Refusal("link_not_readable")',
     [LIVE + "test_d2_a_link_to_a_note_under_an_erasure_request_is_not_readable"]),
    # B4: a core that predates D-2 (no `via`) is read as before D-2 — the gate, the parse and the fields, each alone.
    ("M40", GOV, '        return "via" in claims', '        return True',
     [LIVE + "test_d2_a_pre_d2_core_writes_link_text_verbatim", "test_governor.ContentAndLimits.test_a_pre_d2_core_propose_is_read_as_before_d2"]),
    ("M41", GOV, "self._parse_links(content, by_handle) if d2 else (content, [])", "self._parse_links(content, by_handle)",
     [LIVE + "test_d2_a_pre_d2_core_writes_link_text_verbatim", "test_governor.ContentAndLimits.test_a_pre_d2_core_propose_is_read_as_before_d2"]),
    ("M42", GOV, "(D2_PROPOSE_FIELDS if d2 else frozenset())", "D2_PROPOSE_FIELDS",
     [LIVE + "test_d2_a_pre_d2_core_writes_link_text_verbatim", "test_governor.ContentAndLimits.test_a_pre_d2_core_propose_is_read_as_before_d2"]),
    # B3 / E813: the proposal row records the true rendered length (the clamp removed with the widening migration).
    ("M43", NATIVE, "        row = [values[k] for k in self.COLUMNS]       # byte_length is the true rendered length (E813)",
     '        row = [min(max(1, int(values[k])), 65536) if k == "byte_length" else values[k] for k in self.COLUMNS]',
     [LIVE + "test_d2_256_kib_note_body_round_trips_through_the_door"]),
    ("S1", SQL, "  RAISE EXCEPTION 'immutable proposal identity' USING ERRCODE='23514';", "  NULL;",
     [LIVE + "test_proposal_identity_is_immutable_status_moves_forward_and_the_ledger_is_append_only"]),
    ("S2", SQL, "  RAISE EXCEPTION 'a proposal status moves forward only' USING ERRCODE='23514';", "  NULL;",
     [LIVE + "test_proposal_identity_is_immutable_status_moves_forward_and_the_ledger_is_append_only"]),
    ("S3", SQL, "  RAISE EXCEPTION 'a closed proposal keeps its digest' USING ERRCODE='23514';", "  NULL;",
     [LIVE + "test_proposal_identity_is_immutable_status_moves_forward_and_the_ledger_is_append_only"]),
    ("S4", SQL, " RAISE EXCEPTION 'the write ledger and the proposals are append only' USING ERRCODE='23514';", " RETURN NULL;",
     [LIVE + "test_proposal_identity_is_immutable_status_moves_forward_and_the_ledger_is_append_only"]),
    ("S5", SQL, "   EXISTS(SELECT 1 FROM rb_erasure.requests q WHERE q.deployment_id=h.deployment_id AND q.ref=h.ref)", "   false",
     [LIVE + "test_an_erased_note_is_never_written_again"]),
    ("S6", SQL, " AND c.state='active'\n", "\n", [LIVE + "test_parity_project_unmapped_and_an_inactive_store_compartment"]),
    ("S7", SQL, " v_hash := encode(sha256(convert_to(v_prev||p_body::text,'UTF8')),'hex');",
     " v_hash := encode(sha256(convert_to(p_body::text,'UTF8')),'hex');",
     [LIVE + "test_propose_preview_commit_writes_one_note_through_the_door_and_reads_it_back"]),
    # S2 / G1: documents.accounts is read under the native target, and the binary rule follows the document store
    ("G1a", GOV, '            if doc_cfg_raw is not None and "accounts" in doc_cfg_raw:\n'
                 '                self.doc_accounts = self._parse_doc_accounts(doc_cfg_raw["accounts"], service)\n',
     "",
     [SPLITU + "test_s2_native_and_split_give_the_same_document_admission_under_a_list_and_under_star",
      SPLITU + "test_s2_native_refuses_the_accounts_values_the_split_refuses",
      SPLITU + "test_s2_a_native_governor_refuses_non_personal_binary_documents_at_the_door"]),
    ("G1b", GOV, '        if self.doc_store is not None and media_type not in DOC_TEXT_MEDIA_TYPES and target.kind != "personal":',
     '        if self.split and media_type not in DOC_TEXT_MEDIA_TYPES and target.kind != "personal":',
     [SPLITU + "test_s2_native_and_split_give_the_same_document_admission_under_a_list_and_under_star",
      SPLITU + "test_s2_native_without_accounts_keeps_every_account_but_binary_documents_stay_personal",
      SPLITU + "test_s2_a_native_governor_refuses_non_personal_binary_documents_at_the_door",
      SPLITU + "test_t12g_the_personal_only_rule_covers_every_binary_type_and_every_non_personal_kind"]),
    ("G1c", GOV, """            if getattr(service, "document_erasure", False) is not True:
                raise ValueError("split document store '*' requires document erasure")
            return None""", """            return None""",
     [SPLITU + "test_s2_native_refuses_the_accounts_values_the_split_refuses"]),
    ("G1d", GOV, """                self._doc_binary_admitted(target, p.get("media_type"))
            except Refusal:""", """                pass
            except Refusal:""",
     [SPLITU + "test_s2_a_native_governor_refuses_non_personal_binary_documents_at_the_door",
      SPLITU + "test_t12d_a_binary_document_to_a_non_personal_target_is_refused_under_the_split"]),
]
PROPOSAL = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql" / "0019_governor.sql"


def run(tree, tests, env_extra=None):
    env = {**os.environ, "PYTHONPATH": f"{tree / 'src'}{os.pathsep}{ROOT / 'tests'}", "TMPDIR": os.environ.get("TMPDIR", "/tmp")}
    env.update(env_extra or {})
    proc = subprocess.run([sys.executable, "-m", "unittest", "-v", *tests], cwd=ROOT / "tests", env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=1800)
    lines = proc.stderr.splitlines()
    verdict = {}
    for test in tests:
        name = test.rsplit(".", 1)[1]
        hits = [ln for ln in lines if ln.startswith(name + " ")]
        # No result line (an import or setUpClass failure) is never counted as red: such a mutant proves nothing.
        verdict[test] = hits[-1].rsplit(" ... ", 1)[-1].strip() if hits else "missing"
        # A failing subTest prints its verdict apart from the result line: its FAIL/ERROR header names the test.
        for kind in ("FAIL", "ERROR"):
            if any(ln.startswith(f"{kind}: {name} ") for ln in lines):
                verdict[test] = kind
    return proc.returncode, verdict, proc.stderr[-2000:]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    a = ap.parse_args()
    chosen = [m for m in MUTANTS if not a.only or m[0] in a.only.split(",")]
    named = sorted({t for m in chosen for t in m[4]})
    code, verdict, tail = run(ROOT, named)
    bad = {t: v for t, v in verdict.items() if v != "ok"}
    print(f"control: {len(named)} tests, {'green' if code == 0 and not bad else 'NOT GREEN'}")
    if code or bad:
        print(bad, tail)
        return 2
    red = 0
    for ident, path, anchor, replacement, tests in chosen:
        with tempfile.TemporaryDirectory(prefix="rb-n4-mut-") as tmp:
            tree = Path(tmp)
            shutil.copytree(ROOT / "src", tree / "src")
            extra = {}
            if path == SQL:
                text = PROPOSAL.read_text("utf-8")
                target = tree / "0019_governor.mutant.sql"
                extra["RB_TEST_GOVERNOR_PROPOSAL"] = str(target)
            else:
                target = tree / path
                text = target.read_text("utf-8")
            if text.count(anchor) != 1:
                print(f"{ident}: ANCHOR ERROR ({text.count(anchor)} matches)")
                return 3
            target.write_text(text.replace(anchor, replacement), "utf-8")
            if path != SQL:
                import py_compile
                try:
                    py_compile.compile(str(target), doraise=True)
                except py_compile.PyCompileError:
                    print(f"{ident}: MUTANT DOES NOT COMPILE")
                    return 3
            code, verdict, _tail = run(tree, tests, extra)
        reds = [t for t, v in verdict.items() if v in ("FAIL", "ERROR")]
        ok = len(reds) == len(tests)
        red += ok
        print(f"{ident}: {'RED' if ok else 'SURVIVED'} {verdict}")
    print(f"mutants: {len(chosen)}, red: {red}")
    return 0 if red == len(chosen) else 1


if __name__ == "__main__":
    sys.exit(main())
