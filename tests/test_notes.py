"""Pure checks of native note storage, slice D-1 (notes, MOCs and documents design v1.2, sections 2.2, 2.3, 4.2, 4.6).

No database: the live suite is tests/test_notes_live.py. These pin the random note refs (store-chosen, 128 bits of
operating-system randomness, no title or owner in them), the six note types and their categories, the reservation of
migration number 17 (registered as sql/0017_notes.sql at the bytes the owner ruled, E570), the migration's text (one transaction, nothing granted, every function's search_path pinned, the replay guard
first, the extended erasure path matching the executor), its provisioning file (the governor's grants exactly as
section 4.2 names them), and the executor reading the path from the database (0014 alone or extended).
"""
import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path

from relaybrain.foundation.postgres import erasure, migrations, notes
from support import erasure_fixture

ROOT = Path(__file__).resolve().parents[1]
SQL_DIR = ROOT / "src" / "relaybrain" / "foundation" / "postgres" / "sql"
PROPOSAL_DIR = ROOT / "docs" / "proposals" / "0017-notes"      # only the review record stays here
PROPOSAL = SQL_DIR / "0017_notes.sql"
PROVISIONING = ROOT / "deployment" / "target-roles" / "provision-notes.sql"
# The owner ruled these three files at exactly these bytes (E570); any change voids the ruling.
RULED = {PROPOSAL: "6b7613442f98863ecc2e921b00d91962230f24ce15c2893ef5f4c2daf3dd97e5",
         PROVISIONING: "f371aa1a63d6dcbe8aceff6be7ae3625b9c94b50b8e438b35ceb7072d9ee83ec",
         PROPOSAL_DIR / "README.md": "a881a3c71fc3a705a78d3244c3761baaade2432618122b73cc16b9c93eeee09b"}
CATEGORY_PATTERN = re.compile(r"[A-Za-z0-9:._-]+")   # deployment_config's category item pattern (128 chars max)


def statements(text):
    body = re.sub(r"--[^\n]*", "", text)
    body = re.sub(r"\$([a-z]*)\$.*?\$\1\$", "$body$", body, flags=re.S)
    return [re.sub(r"\s+", " ", s).strip() for s in body.split(";") if s.strip()]


class Refs(unittest.TestCase):
    def test_a_note_ref_is_note_slash_32_random_hex(self):
        refs = {notes.new_note_ref() for _ in range(2000)}
        self.assertEqual(len(refs), 2000)
        for ref in refs:
            self.assertRegex(ref, r"^note/[0-9a-f]{32}$")
            self.assertTrue(notes.is_note_ref(ref))

    def test_the_ref_comes_from_the_random_source_and_nothing_else(self):
        asked = []

        def source(n):
            asked.append(n)
            return "ab" * n
        self.assertEqual(notes.new_note_ref(source), "note/" + "ab" * 16)
        self.assertEqual(asked, [16])
        for bad in (lambda n: "AB" * n, lambda n: "ab" * (n - 1), lambda n: "title-of-the-note", lambda n: "zz" * n):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                notes.new_note_ref(bad)

    def test_is_note_ref(self):
        for bad in ("note/" + "a" * 31, "note/" + "A" * 32, "notes/" + "a" * 32, "note/" + "a" * 33, None, b"note/" + b"a" * 32):
            with self.subTest(bad=bad):
                self.assertFalse(notes.is_note_ref(bad))


class Types(unittest.TestCase):
    def test_six_types_and_their_categories(self):
        self.assertEqual(notes.NOTE_TYPES, ("note", "moc", "architecture", "decision", "session", "howto"))
        self.assertEqual(notes.NOTE_CATEGORIES, tuple("relaybrain:note-" + t for t in notes.NOTE_TYPES))
        for category in notes.NOTE_CATEGORIES:
            self.assertTrue(CATEGORY_PATTERN.fullmatch(category) and len(category) <= 128, category)
        self.assertEqual(notes.note_category("moc"), "relaybrain:note-moc")
        self.assertEqual(notes.note_category("free-type-2"), "relaybrain:note-free-type-2")
        for bad in ("", "Moc", "1note", "a" * 33, "no_te", None, 7):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                notes.note_category(bad)

    def test_the_native_source_declares_the_note_categories_after_the_configured_ones(self):
        self.assertEqual(notes.declared_categories(["relaybrain:note"]),
                         ("relaybrain:note",) + notes.NOTE_CATEGORIES + notes.DOCUMENT_CATEGORIES)
        mixed = ["relaybrain:note-moc", "kf:shared", "relaybrain:document"]
        declared = notes.declared_categories(mixed)
        self.assertEqual(declared[:3], tuple(mixed))
        self.assertEqual(len(declared), len(set(declared)))
        self.assertEqual(set(declared), set(mixed) | set(notes.NOTE_CATEGORIES) | set(notes.DOCUMENT_CATEGORIES))


class Registration(unittest.TestCase):
    def test_number_17_is_registered_at_the_ruled_bytes_and_nothing_is_reserved(self):
        self.assertEqual(dict(migrations.RESERVED), {})   # 0024 (E854) registered at its approved bytes (P-2718)
        self.assertEqual(migrations.REGISTRY[17], ("0017_notes.sql", RULED[PROPOSAL]))
        self.assertEqual(migrations.registered_migration(17).sha256, RULED[PROPOSAL])
        for version, (name, _) in migrations.REGISTRY.items():
            self.assertEqual([n for v, (n, _) in migrations.REGISTRY.items() if n == name], [name])
        self.assertEqual(sorted(migrations.REGISTRY), list(range(1, 41)))     # and 0018 (N5, E584), 0019 (N4, E601), 0020 (D-3, E613) after it, 0021 proposal byte length (E813), 0022 documents (E817), 0023 documents ingest door (P-2597), 0025-0026 group/public compartments, 0030 provider kinds & digestion settings (ATT-B5), 0039 notes connectivity list (Task 72ed3810), 0040 vector search HNSW stability (Task c9145d64)

    def test_the_three_ruled_files_are_byte_identical_to_the_ruling(self):
        for path, digest in RULED.items():
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, path.name)

    def test_registered_in_the_registry_file_the_snapshots_and_the_target_roles(self):
        entry = json.loads((SQL_DIR / "registry.json").read_text("utf-8"))["17"]
        self.assertEqual(entry, {"file": "0017_notes.sql", "sha256": RULED[PROPOSAL]})
        snapshot = json.loads((SQL_DIR / "schema-snapshots.json").read_text("utf-8"))["versions"]["17"]
        self.assertEqual(snapshot["file"], "0017_notes.sql")
        self.assertEqual(sorted(p.name for p in PROPOSAL_DIR.iterdir()), ["README.md"])
        # Only one copy of each file in the tree: the registered migration and its provisioning.
        for name, only in (("0017_notes.sql", PROPOSAL), ("provision-notes.sql", PROVISIONING)):
            copies = [p for top in ("src", "deployment", "docs", "scripts", "tests") for p in (ROOT / top).rglob(name)]
            self.assertEqual(copies, [only])


class ProposalText(unittest.TestCase):
    def setUp(self):
        self.text = PROPOSAL.read_text("utf-8")
        self.statements = statements(self.text)

    def test_one_transaction_and_nothing_granted(self):
        joined = "\n".join(self.statements)
        for word in (r"\bBEGIN\b", r"\bCOMMIT\b", r"\bROLLBACK\b", r"\bVACUUM\b", r"\bCONCURRENTLY\b", r"\bGRANT\b",
                     r"\bCREATE ROLE\b", r"\bALTER ROLE\b", r"\bSET ROLE\b", r"\bOWNER TO\b"):
            self.assertNotRegex(joined, "(?i)" + word)
        self.assertTrue(self.statements[0].startswith("DO $body$"), self.statements[0][:40])
        self.assertIn("'0017_notes is already applied'", self.text)
        self.assertIn("an erasure request is open", self.text)
        self.assertIn("LOCK TABLE rb_erasure.requests IN SHARE ROW EXCLUSIVE MODE", self.text[:self.text.index("CREATE SCHEMA rb_notes")])
        self.assertIn("a head already uses the note ref or category prefix", self.text)

    def test_every_function_pins_its_search_path(self):
        found = 0
        for match in re.finditer(r"CREATE (?:OR REPLACE )?FUNCTION ([a-z_.]+)\((.*?)\$f\$", self.text, re.S):
            found += 1
            self.assertIn("SET search_path=pg_catalog", match.group(0), match.group(1))
        self.assertGreaterEqual(found, 16)
        for line in ("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_notes FROM PUBLIC", "REVOKE ALL ON ALL TABLES IN SCHEMA rb_notes FROM PUBLIC",
                     "REVOKE ALL ON FUNCTION rb_erasure.path() FROM PUBLIC"):
            self.assertIn(line, self.text)

    def test_no_registered_file_is_edited(self):
        for version in migrations.REGISTRY:
            migrations.registered_migration(version)
        # 0014's own definitions stay where they are; 0017 replaces seven bodies of it in the database only.
        replaced = set(re.findall(r"CREATE OR REPLACE FUNCTION (rb_erasure\.[a-z_]+)\(", self.text))
        self.assertEqual(replaced, {"rb_erasure.step_order", "rb_erasure.affected_tables", "rb_erasure.plan_of",
                                    "rb_erasure.deletes_xid", "rb_erasure.run_step", "rb_erasure.close",
                                    "rb_erasure.head_guard"})
        self.assertNotRegex(self.text, r"CREATE OR REPLACE FUNCTION rb_(?!erasure\.)")

    def test_the_extended_path_is_the_executors(self):
        order = re.search(r"FUNCTION rb_erasure\.step_order\(\).*?SELECT ARRAY\[([^\]]*)\]::text\[\]", self.text, re.S).group(1)
        self.assertEqual(tuple(re.findall(r"'([a-z]+)'", order)), erasure.NOTES_STEPS)
        tables = re.search(r"FUNCTION rb_erasure\.affected_tables\(\).*?SELECT ARRAY\[([^\]]*)\]::regclass\[\]", self.text, re.S).group(1)
        self.assertEqual(tuple(re.findall(r"'([a-z_.]+)'", tables)), erasure.NOTES_AFFECTED_TABLES)
        accepted = re.search(r"p_step NOT IN \(([^)]*)\)", self.text).group(1)
        self.assertEqual(tuple(re.findall(r"'([a-z]+)'", accepted)), erasure.NOTES_DB_STEPS)
        xid = re.search(r"FUNCTION rb_erasure\.deletes_xid.*?count\(\*\)=(\d+).*?s\.step IN \(([^)]*)\)", self.text, re.S)
        self.assertEqual(int(xid.group(1)), len(erasure.NOTES_DB_STEPS))
        self.assertEqual(tuple(re.findall(r"'([a-z]+)'", xid.group(2))), erasure.NOTES_DB_STEPS)
        step_check = re.search(r"ADD CONSTRAINT steps_step_check\s+CHECK\(step IN \(([^)]*)\)\)", self.text).group(1)
        self.assertEqual(tuple(re.findall(r"'([a-z]+)'", step_check)), erasure.NOTES_STEPS + ("statistics",))
        self.assertLess(erasure.NOTES_STEPS.index("notes"), erasure.NOTES_STEPS.index("revisions"))
        # Apart from 'notes', the extended path is 0014's, in 0014's order.
        self.assertEqual(tuple(s for s in erasure.NOTES_STEPS if s != "notes"), erasure.STEPS)
        self.assertEqual(tuple(t for t in erasure.NOTES_AFFECTED_TABLES if not t.startswith("rb_notes.")), erasure.AFFECTED_TABLES)

    def test_the_receipt_residuals_are_0014s(self):
        ratified = (SQL_DIR / "0014_erasure.sql").read_text("utf-8")
        self.assertEqual(erasure_fixture.proposal_residuals(self.text), erasure_fixture.proposal_residuals(ratified))


class Provisioning(unittest.TestCase):
    def setUp(self):
        self.statements = statements(PROVISIONING.read_text("utf-8"))

    def test_no_secret_public_grant_membership_or_attribute(self):
        joined = ";".join(self.statements)
        self.assertNotRegex(joined, r"(?i)\bPASSWORD\b")
        self.assertNotRegex(joined, r"(?i)GRANT [^;]* TO PUBLIC")
        self.assertNotRegex(joined, r"(?i)GRANT [^;]*\bROLE\b")
        self.assertNotRegex(joined, r"(?i)\b(DELETE|TRUNCATE|REFERENCES|TRIGGER|CREATE ON|TEMPORARY|ALL PRIVILEGES)\b")
        for s in self.statements:
            self.assertNotRegex(s, r"(?i)(?<!NO)\b(SUPERUSER|CREATEDB|CREATEROLE|REPLICATION|BYPASSRLS)\b", s)
        self.assertIn("ALTER ROLE relaybrain_governor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS",
                      self.statements)

    def test_the_governor_gets_exactly_the_named_grants(self):
        grants = [s for s in self.statements if s.startswith("GRANT ")]
        self.assertEqual(grants, [
            "GRANT USAGE ON SCHEMA rb_publication,rb_content,rb_jobs,rb_notes TO relaybrain_governor",
            "GRANT INSERT(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned)"
            " ON rb_publication.heads TO relaybrain_governor",
            "GRANT UPDATE(content_sha256,byte_length,title,kind,category,publication_version,tombstoned) ON rb_publication.heads TO relaybrain_governor",
            "GRANT SELECT(deployment_id,ref,publication_version,content_sha256) ON rb_publication.heads TO relaybrain_governor",
            "GRANT SELECT(digest,byte_length,media_type),INSERT ON rb_content.objects TO relaybrain_governor",
            "GRANT SELECT(deployment_id,id,ref,publication_version,content_sha256),INSERT ON rb_content.revisions TO relaybrain_governor",
            "GRANT INSERT ON rb_jobs.outbox TO relaybrain_governor",
            "GRANT SELECT,INSERT ON rb_notes.notes,rb_notes.links TO relaybrain_governor",
            "GRANT UPDATE(note_type,captured_by,authority,project_id,task_id,updated_at,tombstoned) ON rb_notes.notes TO relaybrain_governor",
            "GRANT EXECUTE ON FUNCTION rb_notes.erasure_open(uuid,text),rb_notes.admit_link(uuid,text,bigint) TO relaybrain_governor",
            "GRANT EXECUTE ON FUNCTION rb_erasure.path() TO relaybrain_erasure",
        ])


class _Cursor:
    def __init__(self, connection):
        self.c = connection
        self.result = None

    def execute(self, sql, args=()):
        self.c.log.append((sql, args))
        self.result = self.c.answer(sql, args)
        return self

    def fetchone(self):
        return self.result[0] if self.result else None

    def fetchall(self):
        return list(self.result or [])


class _Tx:
    def __init__(self, connection):
        self.c = connection

    def __enter__(self):
        self.c.log.append(("BEGIN", ()))

    def __exit__(self, kind, value, tb):
        self.c.log.append(("ROLLBACK" if kind else "COMMIT", ()))
        return False


class _ExtendedPath:
    """A connection double for the executor's control flow on a database that reports the extended path."""

    def __init__(self, reported, affected=()):
        self.log, self.done, self.autocommit, self.reported, self.affected = [], [], True, reported, affected

    def transaction(self):
        return _Tx(self)

    def cursor(self):
        return _Cursor(self)

    def answer(self, sql, args):
        if sql == erasure.STATE_SQL:
            return [("ref", False, list(self.done), None)]
        if sql == erasure.PATH_PRESENT_SQL:
            return [(self.reported is not None,)]
        if sql == erasure.PATH_SQL:
            return [(self.reported,)]
        if sql == erasure.AFFECTED_SQL:      # the owner's own read of rb_erasure.affected_tables() before compaction
            return [(t,) for t in self.affected]
        if sql == erasure.STEP_SQL:
            self.done.append(args[2])
            return [(1,)]
        if sql == erasure.RECORD_CAS_SQL:
            self.done.append("cas")
            return [(0,)]
        if sql == erasure.CANDIDATES_SQL:
            return []
        if sql == erasure.HORIZON_SQL:
            return [({"phase": "compact", "xid": "7", "clear": True, "blockers": []},)]
        if sql == erasure.MARK_HORIZON_SQL:
            return [({"xid": "7", "blockers": 0},)]
        if sql == erasure.RECORD_COMPACTION_SQL:
            self.done.append("compact")
            return [("0/0",)]
        if sql == erasure.CLOSE_SQL:
            return [({"closed": True},)]
        return [(None,)]


class ExecutorPath(unittest.TestCase):
    D, R = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
    EXTENDED = {"steps": list(erasure.NOTES_STEPS), "affected_tables": list(erasure.NOTES_AFFECTED_TABLES)}
    CHUNKS = {"steps": list(erasure.NOTES_STEPS), "affected_tables": list(erasure.CHUNKS_AFFECTED_TABLES)}   # 0018 on 0017

    def test_path_from(self):
        self.assertEqual(erasure.path_from(None), (erasure.STEPS, erasure.AFFECTED_TABLES))
        self.assertEqual(erasure.path_from(self.EXTENDED), (erasure.NOTES_STEPS, erasure.NOTES_AFFECTED_TABLES))
        self.assertEqual(erasure.path_from(self.CHUNKS), (erasure.NOTES_STEPS, erasure.CHUNKS_AFFECTED_TABLES))
        self.assertEqual(erasure.path_from({"steps": list(erasure.STEPS), "affected_tables": list(erasure.AFFECTED_TABLES)}),
                         (erasure.STEPS, erasure.AFFECTED_TABLES))
        for bad in ({"steps": list(erasure.NOTES_STEPS)}, {"steps": list(erasure.NOTES_STEPS), "affected_tables": list(erasure.AFFECTED_TABLES)},
                    {"steps": list(erasure.STEPS), "affected_tables": list(erasure.NOTES_AFFECTED_TABLES)},
                    {"steps": list(reversed(erasure.NOTES_STEPS)), "affected_tables": list(erasure.NOTES_AFFECTED_TABLES)},
                    {"steps": list(erasure.NOTES_STEPS), "affected_tables": list(erasure.NOTES_AFFECTED_TABLES) + ["pg_catalog.pg_class"]},
                    {"steps": "lexical", "affected_tables": []}, [], "x", dict(self.EXTENDED, extra=1),
                    # 0018's table without 0017's note tables, before them, or with 0014's step order
                    {"steps": list(erasure.NOTES_STEPS), "affected_tables": list(erasure.AFFECTED_TABLES) + ["rb_lexical.lexical_chunks"]},
                    {"steps": list(erasure.NOTES_STEPS), "affected_tables": ["rb_lexical.lexical_chunks"] + list(erasure.NOTES_AFFECTED_TABLES)},
                    {"steps": list(erasure.STEPS), "affected_tables": list(erasure.CHUNKS_AFFECTED_TABLES)}):
            with self.subTest(bad=bad), self.assertRaises(erasure.ErasureRefused):
                erasure.path_from(bad)

    def test_the_executor_follows_the_extended_path_the_database_reports(self):
        for reported, tables in ((self.EXTENDED, erasure.NOTES_AFFECTED_TABLES), (self.CHUNKS, erasure.CHUNKS_AFFECTED_TABLES)):
            with self.subTest(tables=len(tables)):
                c, o = _ExtendedPath(reported), _ExtendedPath(None, tables)
                with tempfile.TemporaryDirectory() as cas:
                    erasure.Eraser(c, o, cas, {"backup_retention_days": 7}).run(self.D, self.R)
                self.assertEqual(c.done, list(erasure.NOTES_STEPS))
                self.assertEqual([s for s, _ in o.log if s.startswith("VACUUM")],
                                 ["VACUUM (FULL, ANALYZE) " + t for t in tables])

    def test_compaction_is_refused_when_the_owners_list_is_not_the_reported_paths(self):
        # The owner reads rb_erasure.affected_tables() again before it rewrites anything: a list that is not the one
        # the path reported (the erasure login's read) stops compaction before the first VACUUM.
        for reported, owners in ((self.CHUNKS, erasure.NOTES_AFFECTED_TABLES), (self.EXTENDED, erasure.CHUNKS_AFFECTED_TABLES),
                                 (self.CHUNKS, ())):
            with self.subTest(owners=len(owners)):
                c, o = _ExtendedPath(reported), _ExtendedPath(None, owners)
                with tempfile.TemporaryDirectory() as cas, self.assertRaisesRegex(erasure.ErasureRefused, "affected tables differ"):
                    erasure.Eraser(c, o, cas, {"backup_retention_days": 7}).run(self.D, self.R)
                self.assertEqual([s for s, _ in o.log if s.startswith("VACUUM")], [])
                self.assertNotIn("compact", c.done)

    def test_a_database_reporting_an_unknown_path_is_refused_before_any_step(self):
        c, o = _ExtendedPath({"steps": ["lexical"], "affected_tables": ["rb_lexical.entries"]}), _ExtendedPath(None)
        with tempfile.TemporaryDirectory() as cas, self.assertRaises(erasure.ErasureRefused):
            erasure.Eraser(c, o, cas, {"backup_retention_days": 7}).run(self.D, self.R)
        self.assertEqual(c.done, [])
        self.assertEqual(o.log, [])


if __name__ == "__main__":
    unittest.main()


class ClusterPagingContractTests(unittest.TestCase):
    def test_notes_door_cluster_paging_contract_and_recheck(self):
        from types import SimpleNamespace
        from relaybrain import notes_door

        valid_cluster = {
            "clusterId": "cluster:compartment:11111111-1111-4111-8111-111111111111",
            "kind": "compartment",
            "label": "Alpha",
            "category": None,
            "compartment": "11111111-1111-4111-8111-111111111111",
            "noteCount": 12,
            "documentCount": 2,
            "mocCount": 1,
        }
        ans = {
            "protocol_version": 2,
            "status": "list",
            "notes": [],
            "truncated": False,
            "clusters": [dict(valid_cluster)],
            "truncatedClusters": True,
            "totalClusters": 75,
            "clusterAfter": 'c:[12,"Alpha","cluster:compartment:11111111-1111-4111-8111-111111111111"]',
            "orphanCount": 0,
            "clusterEdges": [],
            "retrieval": {"status": "complete", "reasons": []},
        }
        self.assertEqual(notes_door.checked(ans, "list"), ans)

        bad_total = dict(ans, totalClusters=-1)
        with self.assertRaises(notes_door.AnswerContract):
            notes_door.checked(bad_total, "list")

        bad_after = dict(ans, clusterAfter="bad\nline")
        with self.assertRaises(notes_door.AnswerContract):
            notes_door.checked(bad_after, "list")

        # _recheck adjusts totalClusters when a compartment leaves scope mid-read
        c2 = dict(
            valid_cluster,
            clusterId="cluster:compartment:22222222-2222-4222-8222-222222222222",
            compartment="22222222-2222-4222-8222-222222222222",
        )
        ans2 = dict(ans, clusters=[dict(valid_cluster), c2], totalClusters=10)
        class _Scope(frozenset):
            owned = frozenset()
        rechecked = notes_door._recheck("list", ans2, _Scope(["11111111-1111-4111-8111-111111111111"]))
        self.assertEqual(len(rechecked["clusters"]), 1)
        self.assertEqual(rechecked["totalClusters"], 9)
        self.assertEqual(rechecked["retrieval"], {"status": "partial", "reasons": ["acl-stale"]})
