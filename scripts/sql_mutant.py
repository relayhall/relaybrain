"""Function-level mutants of REGISTERED migrations, for the mutation proofs (scripts/*_mutation_proof.py).

A registered migration is never edited: its sha256 is pinned (migrations.REGISTRY) and the runner refuses changed
bytes. A mutant is instead one function's definition, read from the migration file, with one guard removed, written
as CREATE OR REPLACE FUNCTION into a temporary file whose path the proof passes to the live suite in
RB_TEST_SQL_MUTANT; tests/support/pg_live.OperatorDatabase applies it, as the superuser, to its disposable database
after the runner built and verified it (CREATE OR REPLACE keeps the function's owner and grants). Every anchor must
be found exactly once inside its function, and the migration files are hashed before and after.

A later registered migration can replace a function an earlier one defined (0017_notes replaces rb_erasure.run_step,
close and deletes_xid of 0014). A mutant built from the earlier definition would put back a function the built
database no longer runs, and the suite would go red for that reason instead of the removed guard. So a mutant is built
only from the definition the LAST registered migration (sql/registry.json, version order) gives: mutate() refuses any
other source, and mutate_latest() finds each anchor among those latest definitions only.
"""
import json
import re
from pathlib import Path

SQL_DIR = Path(__file__).resolve().parent.parent / "src" / "relaybrain" / "foundation" / "postgres" / "sql"
FUNCTION_START = re.compile(r"CREATE (?:OR REPLACE )?FUNCTION ([a-z_]+\.[a-z_]+)\(")


def registered(sql_dir=SQL_DIR):
    """The registered migration files, in version order (sql/registry.json, which the suite pins to migrations.REGISTRY)."""
    entries = json.loads((Path(sql_dir) / "registry.json").read_text("utf-8"))
    return [Path(sql_dir) / entries[key]["file"] for key in sorted(entries, key=int)]


def defines(text, name):
    return re.search(r"CREATE (?:OR REPLACE )?FUNCTION " + re.escape(name) + r"\(", text) is not None


def latest_definer(name, migrations=None):
    """The registered migration whose definition of `name` the built database runs: the last one, in version order,
    that defines it."""
    found = None
    for path in registered() if migrations is None else migrations:
        if defines(Path(path).read_text("utf-8"), name):
            found = Path(path)
    if found is None:
        raise ValueError("no registered migration defines " + name)
    return found


def require_latest(path, name, migrations=None):
    """Refuse a mutant source that is not the definition the built database runs (the negative control)."""
    latest = latest_definer(name, migrations)
    if Path(path).resolve() != latest.resolve():
        raise ValueError("%s is replaced by %s, a later registered migration than %s: a mutant built from %s would"
                         " install a function the database no longer runs" % (name, latest.name, Path(path).name, Path(path).name))
    return latest


def latest_definitions(migrations=None):
    """{name: (migration path, CREATE OR REPLACE statement)} for every function of the registered migrations, each
    from the last migration that defines it."""
    out = {}
    for path in registered() if migrations is None else migrations:
        text = Path(path).read_text("utf-8")
        for name in dict.fromkeys(m.group(1) for m in FUNCTION_START.finditer(text)):
            out[name] = (Path(path), definition(text, name))
    return out


def mutate_latest(edits, migrations=None):
    """CREATE OR REPLACE statements, with `edits` ((anchor, replacement), ...) applied, for the functions the anchors
    fall in, where each anchor must occur exactly once among the LATEST definitions of every registered function (an
    anchor left only in a replaced definition is refused, naming it). Returns (sql, {function name: migration path});
    every source is checked again with require_latest."""
    latest = latest_definitions(migrations)
    grouped = {}
    for anchor, replacement in edits:
        hits = [(name, text.count(anchor)) for name, (_, text) in latest.items() if anchor in text]
        if len(hits) != 1 or hits[0][1] != 1:
            stale = []
            for path in registered() if migrations is None else migrations:
                text = Path(path).read_text("utf-8")
                if anchor in text:
                    stale.append(Path(path).name)
            raise ValueError("anchor not found exactly once among the latest registered definitions (%s; in the files: %s): %s"
                             % (", ".join("%s x%d" % h for h in hits) or "none", ", ".join(stale) or "none", anchor[:60]))
        grouped.setdefault(hits[0][0], []).append((anchor, replacement))
    sql, sources = "", {}
    for name, pairs in grouped.items():
        path, original = latest[name]
        require_latest(path, name, migrations)
        out = original
        for anchor, replacement in pairs:
            out = out.replace(anchor, replacement)
        if out == original:
            raise ValueError("mutant changed nothing in " + name)
        sql += out
        sources[name] = path
    return sql, sources


def definition(text, name):
    """The CREATE [OR REPLACE] FUNCTION statement of `name` (schema-qualified) in a migration's text, as CREATE OR REPLACE."""
    match = re.search(r"CREATE (?:OR REPLACE )?FUNCTION " + re.escape(name) + r"\(", text)
    if match is None or re.search(r"CREATE (?:OR REPLACE )?FUNCTION " + re.escape(name) + r"\(", text[match.end():]):
        raise ValueError("function not defined exactly once: " + name)
    tag = re.compile(r"\bAS\s+(\$[a-z]*\$)").search(text, match.end())
    end = text.index(tag.group(1) + ";", tag.end()) + len(tag.group(1)) + 1
    body = text[match.start():end]
    return "CREATE OR REPLACE FUNCTION" + body[body.index("FUNCTION") + len("FUNCTION"):] + "\n"


def function_containing(text, anchor):
    """The schema-qualified name of the one function whose definition contains `anchor` (exactly once in the file)."""
    if text.count(anchor) != 1:
        raise ValueError("anchor not found exactly once: " + anchor[:60])
    at = text.index(anchor)
    for match in re.finditer(r"CREATE (?:OR REPLACE )?FUNCTION ([a-z_]+\.[a-z_]+)\(", text):
        tag = re.compile(r"\bAS\s+(\$[a-z]*\$)").search(text, match.end())
        end = text.index(tag.group(1) + ";", tag.end()) + len(tag.group(1)) + 1
        if match.start() <= at and at + len(anchor) <= end:
            return match.group(1)
    raise ValueError("anchor is not inside one function: " + anchor[:60])


def mutate_anchors(path, edits):
    """CREATE OR REPLACE statements for every function of the migration at `path` that an (anchor, replacement) of
    `edits` falls in, each with its edits applied (the anchors are located in the whole file, exactly once each).
    Every function must be the latest registered definition (require_latest)."""
    text = Path(path).read_text("utf-8")
    grouped = {}
    for anchor, replacement in edits:
        grouped.setdefault(function_containing(text, anchor), []).append((anchor, replacement))
    return "".join(mutate(path, name, pairs) for name, pairs in grouped.items())


def mutate(path, name, edits, migrations=None):
    """`name`'s definition from the migration at `path` with each (anchor, replacement) applied; each anchor once.
    `path` must be the last registered migration that defines `name` (require_latest)."""
    require_latest(path, name, migrations)
    original = definition(Path(path).read_text("utf-8"), name)
    out = original
    for anchor, replacement in edits:
        if out.count(anchor) != 1:
            raise ValueError("anchor not found exactly once in " + name + ": " + anchor[:60])
        out = out.replace(anchor, replacement)
    if out == original:
        raise ValueError("mutant changed nothing in " + name)
    return out
