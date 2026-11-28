#!/usr/bin/env python3
"""Mutation drill for slice D-1: native note storage, registered migration 0017_notes and the executor's extended path.

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 with pgvector >= 0.8.0 (the live suite creates and drops its
own databases and roles). Run from the repository root:

    RB_TEST_PG_DSN=... python scripts/notes_mutation_proof.py [MUTANT_ID ...]

The unmutated suites must be green first (control), with no test skipped: tests/test_notes_live.py, tests/test_notes.py
and tests/test_postgres_runtime.py. Each mutant then removes one guard and runs the suite that proves it once; every
expected test must be FAIL or ERROR.

The registered migration sql/0017_notes.sql is never edited: an M mutant writes a mutated COPY of it into a
temporary directory and names it in RB_TEST_NOTES_PROPOSAL for that one suite run (tests/test_notes_live.py applies the
file it names to its disposable database). A P mutant edits a Python source file, which is restored byte-for-byte
(sha256 checked, in a finally block) before the next mutant; the proposal is hashed before and after every mutant.
Every anchor must be found exactly once. Exit 0 only when the control is green, every mutant is red on its expected
tests and every file is back to its original bytes.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PG = ROOT / "src" / "relaybrain" / "foundation" / "postgres"
PROPOSAL = PG / "sql" / "0017_notes.sql"
PROPOSAL_ENV = "RB_TEST_NOTES_PROPOSAL"
ERASURE, NOTES, RUNTIME = PG / "erasure.py", PG / "notes.py", ROOT / "src" / "relaybrain" / "runtime_pg.py"
LIVE, PURE, BUILD = "test_notes_live.py", "test_notes.py", "test_postgres_runtime.py"
L = "test_notes_live.NotesLive."
U = "test_notes."
CONTROL_TESTS = {LIVE: 22, PURE: 19, BUILD: None}     # None: count not pinned (a neighbour suite), all must pass

DRILL = L + "test_erasing_a_note_with_links_leaves_only_its_tombstone"
ROLES = L + "test_every_other_role_is_refused_a_note_head"
GOVERNOR = L + "test_the_governor_writes_nothing_but_notes"
TABLES = L + "test_the_note_tables_have_one_writer"
AGREE = L + "test_a_note_head_and_its_row_agree_at_commit"
LINKS = L + "test_links_are_written_with_their_version_bounded_and_never_while_an_erasure_is_open"
RACE = L + "test_a_note_write_racing_open_waits_for_it_and_is_refused"
CLOSE = L + "test_close_refuses_while_a_link_row_or_an_unredacted_note_remains"
SHARED = L + "test_every_deployment_has_one_fixed_shared_area"
GRANTS = L + "test_the_shared_area_takes_no_grant"
REPLAY = L + "test_replaying_the_proposal_is_refused_before_anything_changes"
OPEN = L + "test_the_proposal_is_refused_while_an_erasure_is_open_and_without_0014"
SWEEP = L + "test_every_other_relaybrain_role_is_refused_every_note_write"
LOOKS = L + "test_the_proposal_is_refused_where_a_head_already_looks_like_a_note"
LOCK = L + "test_an_erasure_opening_while_the_proposal_runs_is_waited_for"
HEADGUARD = L + "test_inside_an_erasure_a_head_changes_only_as_the_path_says"
OWN_REF = L + "test_the_erasure_exception_covers_only_its_own_reference"
# 0014's rb_erasure.covers_ref, weakened to "any open request of this transaction's step, whatever its reference": the
# definition is appended to the proposal COPY, so it replaces 0014's in the disposable database only.
ANY_OPEN = """
CREATE OR REPLACE FUNCTION rb_erasure.covers_ref(p_deployment uuid, p_ref text) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT EXISTS(SELECT 1 FROM rb_erasure.requests q WHERE q.deployment_id=p_deployment AND q.id=rb_erasure.current_request(p_deployment)
  AND q.closed_at IS NULL) $f$;
"""

HEAD_RAISE = ("   IF rb_erasure.covers_ref(OLD.deployment_id, OLD.ref) THEN RETURN NEW; END IF;\n  END IF;\n"
              "  RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';")
NEW_NOTE = " v_note := starts_with(NEW.ref,'note/') OR starts_with(NEW.category,'relaybrain:note-');"
OLD_NOTE = "  v_note := v_note OR starts_with(OLD.ref,'note/') OR starts_with(OLD.category,'relaybrain:note-');"
GOV_ONLY = ("  IF NOT (starts_with(NEW.ref,'note/') AND starts_with(NEW.category,'relaybrain:note-'))\n"
            "    OR (TG_OP='UPDATE' AND NOT (starts_with(OLD.ref,'note/') AND starts_with(OLD.category,'relaybrain:note-'))) THEN")
SHAPE = ("  IF NEW.ref COLLATE \"C\" !~ '^note/[0-9a-f]{32}$' OR NEW.category COLLATE \"C\" !~ '^relaybrain:note-[a-z][a-z0-9-]{0,31}$'\n"
         "    OR NEW.kind<>'docs' OR NEW.category='relaybrain:note-erased' THEN")
NOTE_RAISE = (" RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';\nEND $f$;\n"
              "CREATE TRIGGER note_door")
NOTE_DELETE = (" IF TG_OP='DELETE' THEN\n  RAISE EXCEPTION 'note rows are never deleted; erasure redacts them' USING ERRCODE='23514';\n"
               " END IF;\n")
IDENTITY = ("   IF ROW(NEW.deployment_id,NEW.ref,NEW.compartment_id,NEW.owner_account,NEW.created_at)\n"
            "      IS DISTINCT FROM ROW(OLD.deployment_id,OLD.ref,OLD.compartment_id,OLD.owner_account,OLD.created_at) THEN")
REDACTION = "  IF rb_erasure.covers_ref(OLD.deployment_id, OLD.ref) AND NEW.note_type IS NULL"
ADMIT_ERASURE = (" IF EXISTS(SELECT 1 FROM rb_erasure.requests q WHERE q.deployment_id=p_deployment AND q.ref=p_ref AND q.closed_at IS NULL) THEN\n"
                 "  RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';\n END IF;\n IF v_version")
LINK_RAISE = ("  RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';\n END IF;\n"
              " IF TG_OP='DELETE'")
SHARED_TRIGGER = ("CREATE TRIGGER deployment_shared_area AFTER INSERT ON rb_authority.deployments\n"
                  " FOR EACH ROW EXECUTE FUNCTION rb_notes.ensure_shared();\n")
BACKFILL = (" SELECT gen_random_uuid(),d.id,'base','rb:shared','shared','active' FROM rb_authority.deployments d\n"
            " ON CONFLICT (deployment_id,kind,stable_id) DO NOTHING;\n")
BASE_SHAPE = ("ALTER TABLE rb_authority.compartments ADD CONSTRAINT compartments_base_shape\n"
              " CHECK(kind<>'base' OR (stable_id='rb:shared' AND label='shared' AND state='active'));\n")
HEAD_FK = (" CONSTRAINT notes_head FOREIGN KEY(deployment_id,ref) REFERENCES rb_publication.heads(deployment_id,ref)\n"
           "  DEFERRABLE INITIALLY DEFERRED,\n")
CLOSE_LINKS = "  WHEN EXISTS(SELECT 1 FROM rb_notes.links WHERE deployment_id=p_deployment AND from_ref=q.ref) THEN 'note links'\n"
REVISION_RAISE = ("  RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';\n END IF;\n RETURN NEW;\n"
                  "END $f$;\nCREATE TRIGGER note_revision_door")
NOTE_ONLY = "' THEN RAISE EXCEPTION 'not a note reference' USING ERRCODE='22023'; END IF;\n"
ERASED_CATEGORY = "   category=CASE WHEN (starts_with(ref,'note/') OR starts_with(category,'relaybrain:note-')) THEN 'relaybrain:note-erased' ELSE category END,\n"
CLOSE_CATEGORY = ("\n    AND NOT ((starts_with(ref,'note/') OR starts_with(category,'relaybrain:note-')) AND category<>'relaybrain:note-erased'))"
                  " THEN 'an unredacted head'")
HEAD_GUARD = ("   OR (NEW.category IS DISTINCT FROM OLD.category AND NOT ((starts_with(OLD.ref,'note/') OR starts_with(OLD.category,'relaybrain:note-'))\n"
              "      AND NEW.category='relaybrain:note-erased')) THEN")
CLOSE_NOTE = ("  WHEN EXISTS(SELECT 1 FROM rb_notes.notes WHERE deployment_id=p_deployment AND ref=q.ref AND note_type IS NOT NULL)"
              " THEN 'an unredacted note'\n")

# (id, guard removed, {file: ((anchor, replacement), ...)}, suite, expected red tests)
MUTANTS = (
    ("M1", "head door: every role but the governor is refused a note head", {PROPOSAL: ((HEAD_RAISE, HEAD_RAISE.replace(
        "  RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';", "  RETURN NEW;")),)}, LIVE, {ROLES}),
    ("M2", "head door: a note by its category alone", {PROPOSAL: (
        (NEW_NOTE, " v_note := starts_with(NEW.ref,'note/');"), (OLD_NOTE, "  v_note := v_note OR starts_with(OLD.ref,'note/');"))}, LIVE, {ROLES}),
    ("M3", "head door: a note by its ref alone", {PROPOSAL: (
        (NEW_NOTE, " v_note := starts_with(NEW.category,'relaybrain:note-');"),
        (OLD_NOTE, "  v_note := v_note OR starts_with(OLD.category,'relaybrain:note-');"))}, LIVE, {ROLES}),
    ("M4", "head door: the governor writes notes only", {PROPOSAL: ((GOV_ONLY, "  IF false THEN"),)}, LIVE, {GOVERNOR}),
    ("M5", "head door: the note head shape", {PROPOSAL: ((SHAPE, "  IF false THEN"),)}, LIVE, {GOVERNOR}),
    ("M6", "head door: no move between compartments", {PROPOSAL: (("   IF NEW.compartment_id<>OLD.compartment_id THEN", "   IF false THEN"),)},
     LIVE, {GOVERNOR}),
    ("M7", "head door: an erased note's head is never written again",
     {PROPOSAL: (("n.ref=OLD.ref AND n.note_type IS NULL) THEN", "n.ref=OLD.ref AND false) THEN"),)}, LIVE, {DRILL}),
    ("M8", "head door: the erasure path redacts a note's head", {PROPOSAL: ((
        "   IF rb_erasure.covers_ref(OLD.deployment_id, OLD.ref) THEN RETURN NEW; END IF;", "   NULL;"),)}, LIVE, {DRILL}),
    ("M9", "note door: every role but the governor is refused a note row", {PROPOSAL: ((NOTE_RAISE, NOTE_RAISE.replace(
        " RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';",
        " IF TG_OP='DELETE' THEN RETURN OLD; END IF; RETURN NEW;")),)}, LIVE, {TABLES}),
    ("M10", "note door: note rows are never deleted", {PROPOSAL: ((NOTE_DELETE, ""),)}, LIVE, {TABLES}),
    ("M11", "note door: a note's identity is immutable", {PROPOSAL: ((IDENTITY, "   IF false THEN"),)}, LIVE, {TABLES}),
    ("M12", "note door: only the erasure path redacts, and only its reference", {PROPOSAL: ((REDACTION, REDACTION.replace(
        "rb_erasure.covers_ref(OLD.deployment_id, OLD.ref)", "true")),)}, LIVE, {TABLES}),
    ("M13", "note door: the erasure path can redact", {PROPOSAL: ((REDACTION, REDACTION.replace(
        "rb_erasure.covers_ref(OLD.deployment_id, OLD.ref)", "false")),)}, LIVE, {DRILL}),
    ("M14", "note door: no governor write while an erasure is open",
     {PROPOSAL: (("  IF rb_notes.erasure_open(NEW.deployment_id, NEW.ref) THEN", "  IF false THEN"),)}, LIVE, {LINKS}),
    ("M15", "erasure_open waits for an open() in progress (head lock)", {PROPOSAL: ((
        " PERFORM 1 FROM rb_publication.heads h WHERE h.deployment_id=p_deployment AND h.ref=p_ref FOR KEY SHARE;\n RETURN EXISTS",
        " RETURN EXISTS"),)}, LIVE, {RACE}),
    ("M16", "links: the head's current version only", {PROPOSAL: ((" IF v_version IS DISTINCT FROM p_version THEN", " IF false THEN"),)},
     LIVE, {LINKS}),
    ("M17", "links: at most 200 per version", {PROPOSAL: ((")>=200 THEN", ")>=100000 THEN"),)}, LIVE, {LINKS}),
    ("M18", "links: none while an erasure is open", {PROPOSAL: ((ADMIT_ERASURE, " IF v_version"),)}, LIVE, {LINKS}),
    ("M19", "links: admit_link waits for an open() in progress (head lock)", {PROPOSAL: ((
        "  WHERE h.deployment_id=p_deployment AND h.ref=p_ref FOR UPDATE;", "  WHERE h.deployment_id=p_deployment AND h.ref=p_ref;"),)},
     LIVE, {RACE}),
    ("M20", "links: the governor only", {PROPOSAL: ((LINK_RAISE, LINK_RAISE.replace(
        "  RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';", "  RETURN NEW;")),)}, LIVE, {TABLES}),
    ("M21", "links: append only", {PROPOSAL: ((" RAISE EXCEPTION 'note links are append only' USING ERRCODE='23514';",
                                               " IF TG_OP='DELETE' THEN RETURN OLD; END IF; RETURN NEW;"),)}, LIVE, {TABLES}),
    ("M22", "links: deleted only by the erasure path for its reference", {PROPOSAL: ((
        "  IF rb_erasure.covers_ref(OLD.deployment_id, OLD.from_ref) THEN RETURN OLD; END IF;", "  RETURN OLD;"),)}, LIVE, {TABLES}),
    ("M23", "agreement: a note head has its note row", {PROPOSAL: ((
        "  RAISE EXCEPTION 'a note head without its note row' USING ERRCODE='23503';", "  RETURN NULL;"),)}, LIVE, {AGREE}),
    ("M24", "agreement: the compartment", {PROPOSAL: ((" IF n.compartment_id<>h.compartment_id THEN", " IF false THEN"),)}, LIVE, {AGREE}),
    ("M25", "agreement: the tombstone", {PROPOSAL: ((" IF n.tombstoned<>h.tombstoned THEN", " IF false THEN"),)}, LIVE, {AGREE}),
    ("M26", "agreement: the type", {PROPOSAL: ((" IF n.note_type IS NOT NULL AND h.category<>'relaybrain:note-'||n.note_type THEN",
                                                " IF false THEN"),)}, LIVE, {AGREE}),
    ("M27", "a note row needs its head (deferred foreign key)", {PROPOSAL: ((HEAD_FK, ""),)}, LIVE, {AGREE}),
    ("M28", "shared area: every new deployment gets one", {PROPOSAL: ((SHARED_TRIGGER, ""),)}, LIVE, {SHARED}),
    ("M29", "shared area: every existing deployment gets one", {PROPOSAL: ((BACKFILL, " SELECT gen_random_uuid(),d.id,'base','rb:shared',"
                                                                             "'shared','active' FROM rb_authority.deployments d WHERE false\n"
                                                                             " ON CONFLICT (deployment_id,kind,stable_id) DO NOTHING;\n"),)},
     LIVE, {SHARED}),
    ("M30", "shared area: fixed", {PROPOSAL: ((" IF OLD.kind='base' OR (TG_OP='UPDATE' AND NEW.kind='base') THEN", " IF false THEN"),)},
     LIVE, {SHARED}),
    ("M31", "shared area: the only base compartment", {PROPOSAL: ((BASE_SHAPE, ""),)}, LIVE, {SHARED}),
    ("M32", "shared area: no grant", {PROPOSAL: (("   AND c.kind='base') THEN", "   AND false) THEN"),)}, LIVE, {GRANTS}),
    ("M33", "erasure: the notes step deletes the link rows", {PROPOSAL: ((
        "  DELETE FROM rb_notes.links WHERE deployment_id=p_deployment AND from_ref=q.ref;", "  NULL;"),)}, LIVE, {DRILL}),
    ("M34", "erasure: the notes step redacts the note row", {PROPOSAL: ((
        "   WHERE deployment_id=p_deployment AND ref=q.ref AND note_type IS NOT NULL;", "   WHERE false;"),)}, LIVE, {DRILL}),
    ("M35", "erasure: close refuses while a link row remains", {PROPOSAL: ((CLOSE_LINKS, ""),)}, LIVE, {CLOSE}),
    ("M36", "erasure: close refuses while an unredacted note row remains", {PROPOSAL: ((CLOSE_NOTE, ""),)}, LIVE, {CLOSE}),
    ("M37", "erasure: eight database steps make the deletes' xid", {PROPOSAL: (("count(*)=8 THEN", "count(*)=7 THEN"),)}, LIVE, {DRILL}),
    ("M38", "erasure: the step order puts 'notes' before 'revisions'", {PROPOSAL: ((
        "'artifacts','notes','revisions','objects','head','cas','compact']::text[]", "'artifacts','revisions','notes','objects','head','cas','compact']::text[]"),)},
     LIVE, {DRILL}),
    ("M39", "erasure: compaction rewrites the note tables (database list)", {PROPOSAL: (("\n  'rb_notes.links','rb_notes.notes',", "\n  "),)},
     LIVE, {DRILL}),
    ("M40", "replay: a second application is refused first", {PROPOSAL: ((
        "  RAISE EXCEPTION '0017_notes is already applied' USING ERRCODE='55000';", "  NULL;"),)}, LIVE, {REPLAY}),
    ("M41", "the migration waits for open erasure requests", {PROPOSAL: ((
        "  RAISE EXCEPTION '0017_notes refused: an erasure request is open; close it first' USING ERRCODE='55000';", "  NULL;"),)}, LIVE, {OPEN}),
    ("M42", "the migration needs 0014", {PROPOSAL: ((
        "  RAISE EXCEPTION '0017_notes needs the erasure path of 0014' USING ERRCODE='55000';", "  NULL;"),)}, LIVE, {OPEN}),
    ("M43", "revision door: no other role writes a note's revision", {PROPOSAL: ((REVISION_RAISE, REVISION_RAISE.replace(
        "  RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';", "  RETURN NEW;")),)}, LIVE, {SWEEP}),
    ("M44", "revision door: the governor writes no other reference's revision", {PROPOSAL: ((
        "  IF NEW.ref COLLATE \"C\" !~ '^note/[0-9a-f]{32}$' THEN\n   RAISE EXCEPTION 'the governor writes notes only'",
        "  IF false THEN\n   RAISE EXCEPTION 'the governor writes notes only'"),)}, LIVE, {GOVERNOR}),
    ("M45", "revision door: the table owner only inside the erasure path", {PROPOSAL: ((
        "   IF rb_erasure.covers_ref(NEW.deployment_id, NEW.ref) THEN RETURN NEW; END IF;", "   RETURN NEW;"),)}, LIVE, {SWEEP}),
    ("M46", "outbox door: the governor's outbox rows are 'notes/...' only", {PROPOSAL: ((
        "IF current_user='relaybrain_governor' AND NOT starts_with(NEW.effect_kind,'notes/') THEN", "IF false THEN"),)}, LIVE, {GOVERNOR}),
    ("M47", "erasure_open locks note heads only", {PROPOSAL: ((
        NOTE_ONLY + " PERFORM 1 FROM rb_publication.heads h WHERE h.deployment_id=p_deployment AND h.ref=p_ref FOR KEY SHARE;",
        "' THEN NULL; END IF;\n PERFORM 1 FROM rb_publication.heads h WHERE h.deployment_id=p_deployment AND h.ref=p_ref FOR KEY SHARE;"),)},
     LIVE, {GOVERNOR}),
    ("M48", "admit_link locks note heads only", {PROPOSAL: ((NOTE_ONLY + " SELECT h.publication_version INTO v_version",
                                                            "' THEN NULL; END IF;\n SELECT h.publication_version INTO v_version"),)},
     LIVE, {GOVERNOR}),
    ("M49", "erasure: a note head's category is neutralised", {PROPOSAL: ((ERASED_CATEGORY, ""),)}, LIVE, {DRILL}),
    ("M50", "erasure: close requires the neutralised category (with the head step not setting it)",
     {PROPOSAL: ((ERASED_CATEGORY, ""), (CLOSE_CATEGORY, ") THEN 'an unredacted head'"))}, LIVE, {DRILL}),
    ("M51", "head guard: the erasure path may set a note head's category to the erased one",
     {PROPOSAL: ((HEAD_GUARD, "   OR NEW.category IS DISTINCT FROM OLD.category THEN"),)}, LIVE, {DRILL}),
    ("M52", "head guard: and to nothing else, and never for a document that is not a note",
     {PROPOSAL: ((HEAD_GUARD, "   OR false THEN"),)}, LIVE, {HEADGUARD}),
    ("M53", "head door: no governor head in the erased category", {PROPOSAL: ((
        " OR NEW.category='relaybrain:note-erased' THEN\n   RAISE EXCEPTION 'note head shape'", " THEN\n   RAISE EXCEPTION 'note head shape'"),)},
     LIVE, {GOVERNOR}),
    ("M54", "the migration refuses a database with a note-like head", {PROPOSAL: ((
        "  RAISE EXCEPTION '0017_notes refused: a head already uses the note ref or category prefix' USING ERRCODE='55000';", "  NULL;"),)},
     LIVE, {LOOKS}),
    ("M55", "the migration's open-request check holds the journal lock", {PROPOSAL: ((
        " LOCK TABLE rb_erasure.requests IN SHARE ROW EXCLUSIVE MODE;\n", ""),)}, LIVE, {LOCK}),
    ("M56", "the erasure exception covers its own reference only (covers_ref weakened to any open request)", {PROPOSAL: ((
        "REVOKE ALL ON FUNCTION rb_erasure.path() FROM PUBLIC;\n", "REVOKE ALL ON FUNCTION rb_erasure.path() FROM PUBLIC;\n" + ANY_OPEN),)},
     LIVE, {OWN_REF}),
    ("P1", "executor: follows the path the database reports", {ERASURE: ((
        "        steps, tables = self.path()\n", "        steps, tables = STEPS, AFFECTED_TABLES\n"),)},
     LIVE, {DRILL}),
    ("P2", "executor: compaction rewrites the tables of the reported path", {ERASURE: ((
        "        for table in tables:\n", "        for table in AFFECTED_TABLES:\n"),)}, LIVE, {DRILL}),
    ("P3", "executor: an unknown path is refused", {ERASURE: ((
        "    raise ErasureRefused('unknown erasure path')", "    return tuple(steps), tuple(tables)"),)},
     PURE, {U + "ExecutorPath.test_path_from", U + "ExecutorPath.test_a_database_reporting_an_unknown_path_is_refused_before_any_step"}),
    ("P7", "executor: compaction refused unless the owner's list is the reported path's", {ERASURE: ((
        "        if not listed or listed != list(tables):\n", "        if not listed:\n"),)},
     PURE, {U + "ExecutorPath.test_compaction_is_refused_when_the_owners_list_is_not_the_reported_paths"}),
    # The registered top (0022_documents) reports the documents path: 0017's note step, 0018's table, 0022's.
    ("P8", "executor: the path the registered top reports is known", {ERASURE: ((
        "    if (tuple(steps), tuple(tables)) == (DOCUMENTS_STEPS, DOCUMENTS_AFFECTED_TABLES):\n"
        "        return DOCUMENTS_STEPS, DOCUMENTS_AFFECTED_TABLES\n", ""),)},
     LIVE, {DRILL}),
    ("P4", "refs: drawn from the random source", {NOTES: (("    ref = REF_PREFIX + random_hex(REF_RANDOM_BYTES)\n",
                                                          "    ref = REF_PREFIX + '0' * 32\n"),)},
     PURE, {U + "Refs.test_a_note_ref_is_note_slash_32_random_hex", U + "Refs.test_the_ref_comes_from_the_random_source_and_nothing_else"}),
    ("P5", "refs: the shape is checked", {NOTES: (("    if REF_PATTERN.fullmatch(ref) is None:\n        raise ValueError(\"note ref\")\n",
                                                   "    pass\n"),)},
     PURE, {U + "Refs.test_the_ref_comes_from_the_random_source_and_nothing_else"}),
    ("P6", "descriptor: the native source declares the note categories", {RUNTIME: ((
        "declared_categories(categories),bounds", "categories,bounds"),)},
     BUILD, {"test_postgres_runtime.RuntimeTests.test_actual_builder_composes_uuid_driver"}),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def run_suite(suite, extra_env=None):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    env.pop(PROPOSAL_ENV, None)
    env.update(extra_env or {})
    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", suite, "-v"],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=3600, stdin=subprocess.DEVNULL)
    outcomes = {}
    for name, where, status in RESULT_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status.split()[0]
    for status, name, where in SUMMARY_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status
    return proc.returncode, outcomes, proc.stderr + proc.stdout


def main():
    if not os.environ.get("RB_TEST_PG_DSN"):
        print("RB_TEST_PG_DSN is not set: refusing (the live tests would skip and prove nothing)")
        return 2
    only = set(sys.argv[1:])
    report = {"control": {}, "mutants": []}
    for suite, count in CONTROL_TESTS.items():
        code, outcomes, log = run_suite(suite)
        ran = {k: v for k, v in outcomes.items() if v != "skipped"}
        report["control"][suite] = {"exit": code, "tests": len(ran), "outcomes": sorted(set(ran.values())),
                                    "skipped": sorted(k for k, v in outcomes.items() if v == "skipped")}
        if code != 0 or (count is not None and len(ran) != count) or set(ran.values()) != {"ok"} or len(outcomes) != len(ran):
            print(log)
            print(json.dumps(report, indent=1))
            print("CONTROL NOT GREEN: refusing to run mutants")
            return 1
    passed = True
    proposal_digest = hashlib.sha256(PROPOSAL.read_bytes()).hexdigest()
    for mid, guard, edits, suite, expected in MUTANTS:
        if only and mid not in only:
            continue
        originals = {path: path.read_bytes() for path in edits if path != PROPOSAL}
        digests = {path: hashlib.sha256(data).hexdigest() for path, data in originals.items()}
        mutated, error = {}, None
        for path, transform in edits.items():
            text = path.read_text("utf-8")
            out = text
            for anchor, replacement in transform:
                if text.count(anchor) != 1:
                    error = "anchor not found exactly once in %s: %s" % (path.name, anchor[:60])
                    break
                out = out.replace(anchor, replacement)
            if error:
                break
            if out == text:
                error = "mutant changed nothing in " + path.name
                break
            mutated[path] = out
        if error:
            report["mutants"].append({"id": mid, "error": error})
            passed = False
            continue
        scratch = tempfile.TemporaryDirectory(prefix="rb-d1-mutant-")
        try:
            extra_env = {}
            for path, out in mutated.items():
                if path == PROPOSAL:
                    target = Path(scratch.name) / PROPOSAL.name
                    target.write_text(out, "utf-8")
                    extra_env[PROPOSAL_ENV] = str(target)
                else:
                    path.write_bytes(out.encode("utf-8"))
            compiled = all(subprocess.run([sys.executable, "-c", f"import ast; ast.parse(open({str(p)!r}).read())"],
                                          capture_output=True).returncode == 0 for p in mutated if p.suffix == ".py")
            code, outcomes, log = run_suite(suite, extra_env)
        finally:
            for path, data in originals.items():
                path.write_bytes(data)
            scratch.cleanup()
        restored = all(hashlib.sha256(path.read_bytes()).hexdigest() == digests[path] for path in originals) \
            and hashlib.sha256(PROPOSAL.read_bytes()).hexdigest() == proposal_digest
        red = sorted(k for k, v in outcomes.items() if v in ("FAIL", "ERROR"))
        missing = sorted(t for t in expected if outcomes.get(t) not in ("FAIL", "ERROR"))
        ok = compiled and code != 0 and not missing and restored
        passed &= ok
        report["mutants"].append({"id": mid, "guard": guard, "files": sorted(p.name for p in mutated), "compiles": compiled, "exit": code,
                                  "red": [r.rsplit(".", 1)[-1] for r in red], "expected_red_missing": missing, "restored": restored,
                                  "verdict": "red" if ok else "NOT RED"})
    print(json.dumps(report, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed and not only else "PASSED (subset)" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
