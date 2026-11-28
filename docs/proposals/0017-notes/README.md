# Proposal: migration 0017_notes (notes design v1.2, slice D-1) — for the owner's ruling

**Not registered, not applied to any installed base.** The ratified notes, MOCs and documents design (v1.2, sections
2.2, 4.2, 4.3 and 4.6) approved `0017_notes` in principle and asked for the migration itself to come back as its own
ruling, because it extends the ratified erasure path of 0014. Number 17 is reserved for it (`migrations.RESERVED`);
nothing else may be registered under it. This directory is that migration, written out for the ruling:

- `0017_notes.sql` — the migration, exact SQL;
- `provision-notes.sql` — its role provisioning (one new login, `relaybrain_governor`, plus EXECUTE on
  `rb_erasure.path()` for the existing erasure login);
- the live suite `tests/test_notes_live.py` applies both files to disposable databases; `tests/test_notes.py` pins
  their text; `scripts/notes_mutation_proof.py` removes each guard and requires the named test to go red.

On registration the two SQL files move, byte-identically, into `src/relaybrain/foundation/postgres/sql/` and
`deployment/target-roles/`, the registry, `sql/registry.json` and a schema snapshot gain version 17, and the
store-roles census (`tests/test_store_roles_live.py`) classifies the `rb_notes` tables.

## What the ruling would accept

1. **The note tables.** `rb_notes.notes` (ref, compartment, type, owner Account, who captured it, authority stamp
   `agent-derived` | `human-authored`, project, Task, created/updated, tombstone; a live row has every content
   column, an erased row only ref, compartment and tombstone) with a deferred foreign key to its head, and
   `rb_notes.links` (one row per link token of one note version: a note ref with its cited version, a Report id with
   its content hash, a Task id with the stream entry the author read, or an attachment sha256; anchor text up to 200
   characters; at most 200 rows per version).
2. **One write door, enforced by the store (E254).** A head whose ref starts `note/` or whose category starts
   `relaybrain:note-`, a revision of a `note/` ref, and every row of the two note tables, is written only by
   `relaybrain_governor`; the store refuses that role every other head and every other revision, outbox rows that are
   not of kind `notes/...`, a malformed note head (`note/<32 hex>`, kind `docs`, `relaybrain:note-<type>`, never
   `relaybrain:note-erased`), a move between compartments, a change of a note's identity, and any write to a note
   after its erasure; its two helper functions lock note heads only. Every other `relaybrain_*` role and a superuser
   are refused (a census test sweeps them all), except the table owner inside the erasure path for a reference its
   open request covers (the 0014 mechanism). A superuser can still write by assuming the governor role or disabling a
   trigger (disclosed). The governor also writes content commitments (`rb_content.objects`, keyed by digest, no
   reference): like the ingest worker it can record a commitment first, and a wrong length or media type from either
   makes the other's write of the same bytes refuse — the existing two-writer residual of a shared content store.
3. **Agreement at commit.** A note head has its note row, in the same compartment, with the same tombstone, and a
   live row's type is the head's category; a note row without its head cannot commit.
4. **The shared area.** One base compartment `rb:shared` (kind `base`, a new value of the compartment kind CHECK)
   per deployment: made by the migration for every deployment that exists, and by a trigger for every new one. It
   never changes, is never disabled or removed (the lifecycle sweep only touches managed compartments), no other
   row becomes one, and it takes no grant: its writers are the lifecycle snapshot's `shared_writers` list, applied by
   the Governor (D-2), never a grant row.
5. **The erasure extension (section 4.6).** A step `notes`, run before `revisions` (a link row references its
   revision): it deletes the reference's link rows and redacts its note row. The head step also sets a note head's
   category (its type, content-derived) to `relaybrain:note-erased`. 0014's `step_order`, `affected_tables`
   (compaction also rewrites the two note tables), `plan_of` (the plan also lists the link rows), `deletes_xid` (eight
   database steps), `run_step`, `head_guard` (the erasure's own head update may also set that category, for a note head
   only) and `close` (absence checks for link rows, an unredacted note row and an unneutralised note category) are
   redefined here; 0014's file is untouched and its six receipt residuals are unchanged. `rb_erasure.path()` reports
   the step order and the tables, and the executor follows it. A link row cannot be written while an erasure is
   open for its note. The migration refuses to apply while any erasure request is open, so no request mixes the two
   step orders.
6. **Replay.** The file is one transaction (no transaction control, no `VACUUM`, no `CONCURRENTLY`); its first
   statement refuses a database that already carries it, lacks 0014, has an open erasure request (checked under a
   SHARE ROW EXCLUSIVE lock on the request journal, so no open() can slip in) or already holds a head with the note ref
   or category prefix, before anything changes.

## Review notes (the writer's, for the independent review)

- **Not in this migration, by the slice table (section 8):** the read paths. `rb:shared` is created here, but making a
  base compartment readable by every admitted principal changes `rb_access.native_scope` (0007, owned by
  `relaybrain_native_owner` after provisioning) and `authority.RESOLVE_SQL`; that lands with the Governor's
  read-back (D-2) and the neighbourhood read (D-3), before any note can be written there. Until then the native
  read scope never includes it. The Governor's `rb_governor` schema (proposals, jti, ledger) is D-2's, with its own
  migration and ruling.
- **Grants beyond the design's list:** SELECT only, on the columns a commit statement reads: the four head columns
  of the publication-version compare-and-set and of `revisions.record`'s re-read (deployment, ref, version, content
  hash), the three object columns `cas.ensure_object` re-reads after a conflict (digest, length, media type), and the
  five revision columns `revisions.record` re-reads. Column grants cannot narrow rows, so the governor login can read
  those columns — a document's name, version and content hash — of every document, never its title, compartment,
  category or bytes.
- **Every erasure after 0017 has a `notes` step:** a reference that is not a note records it with 0 rows
  (`erased.notes = 0` in its receipt). No DELETE, TRUNCATE, REFERENCES or TRIGGER anywhere; no UPDATE of a head's
  identity or compartment.
- **Cost on other paths:** the door triggers on heads, revisions and outbox rows and the deferred agreement
  trigger run on every insert or update there (prefix tests and, for a note head only, two row reads); the
  base-compartment guards run on compartment and grant writes. No row of a document that is not a note is changed,
  and its writes are refused only where they would make it a note.
- **At registration:** `migration_equality`'s reverse export lists every compartment of a deployment; a database
  with 0017 has one more (`rb:shared`), so a legacy-import equality check run after 0017 must leave base
  compartments out.
