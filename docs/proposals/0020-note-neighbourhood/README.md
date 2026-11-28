# Proposal: migration 0020_note_neighbourhood (notes design v1.2 section 6, slice D-3) — for the owner's ruling

**Not registered, not applied to any installed base, number not reserved by this slice.** Every RelayBrain migration
goes to the owner as its own ruling before it merges (E454). This directory is that migration, written out for the
ruling:

- `0020_note_neighbourhood.sql` — the migration, exact SQL;
- `provision-neighbourhood.sql` — its role provisioning (no new role);
- the live suite `tests/test_note_neighbourhood_live.py` applies both files to disposable databases;
  `tests/test_note_neighbourhood.py` pins that the two function bodies are exactly the native source's direct-mode
  statements (`src/relaybrain/foundation/postgres/neighbourhood.py`, `STATEMENT` and `REFERENCES`, every `%(name)s`
  written `p_name`); `scripts/neighbourhood_mutation_proof.py` removes each guard and requires the named test to go red.

Number 20 is taken because 19 is the Governor native target's proposal (`0019_governor`, its own lane); the two are
independent and either may be ruled first, but the registry numbers them in the order they are registered. On
registration the SQL file moves, byte-identically, into `src/relaybrain/foundation/postgres/sql/`, the provisioning
file into `deployment/target-roles/` (after `provision-notes.sql` in `pg_live.STORE_PROVISIONING` and the operator's
order), the registry, `sql/registry.json` and a schema snapshot gain the version, and the store-roles census classifies
the two functions.

## What the ruling would accept

1. **Two read functions in `rb_notes`, nothing else.** `rb_notes.neighbourhood(deployment, chain, start, compartments,
   kinds, categories, depth, after_depth, after_ref, limit)` returns `(ref, depth, linked, backlinked)` for the notes
   linked to and from a start note; `rb_notes.note_references(deployment, chain, start, compartments, kinds, categories,
   limit)` returns the start note's Report and Task links `(link_kind, target, cited_revision)` at its current version.
   No table, column, trigger or registered function changes; 0003 (the access audit), 0014 and 0017 are untouched.
2. **The read scope is in the statement (section 6).** Every step of the walk lands only on a note whose current head
   is not tombstoned, sits in an active Compartment of the caller's scope (the array the native source resolved through
   `rb_access.native_scope` for the verified caller, exactly as search passes it), and matches the caller's filter. So
   the walk never passes THROUGH a note the caller cannot read and never returns one. A link counts only when the
   CURRENT version of a readable note wrote it: a retired note's links stop counting, an erased note has none.
3. **The page cap after the filter.** The rows are ordered by (depth, ref in "C" order) and limited after that filter;
   the caller asks for one row more than a page (24 + 1) so `truncated` is true only when another readable note exists,
   and continues after the last released (depth, ref).
4. **The same binding as search.** Like `rb_lexical.search_refs` (0008), each function refuses (`42501`) a
   `session_user` that is not the native login bound to this deployment and chain in `rb_access.native_logins`, and
   refuses out-of-bounds arguments (`23514`) before reading anything.
5. **Least privilege.** Both functions are owned by `relaybrain_lexical_owner` (NOLOGIN), the owner of the search
   functions, which gains only USAGE on `rb_notes` and SELECT on the six link columns the walk reads
   (`deployment_id, from_ref, from_version, link_kind, target, cited_revision`; never `anchor_text` or `token`). It
   already reads the heads, the Compartments and `native_logins`. The native login gains USAGE on `rb_notes` and
   EXECUTE on the two functions; it still holds no privilege on any table.

## Until it is ruled

The neighbourhood read works in direct mode (the isolated owner-fixture path) and is fully tested there and, with the
proposal applied, in capability mode. A production source runs in capability mode, so until 0020 is registered its
`POST /knowledge/notes/neighbourhood` answers `503 unavailable` (the function is missing; nothing is read and the
denial is audited as `store_unavailable`), and the core relays it as `source_unavailable`. The core relays the read to
a source only while that source's descriptor declares `knowledgeSource.notes = {protocol_version: 1, neighbourhood:
true}`, so an operator declares it only after 0020 is installed.

## Residuals, stated

- The walk's cost grows with the backlinks of the notes at depth 1 (a note may be linked by many notes); it is bounded
  by the native transaction's 3 s statement timeout, and a timeout answers 503, never a partial page.
- Titles are released unfenced (search fences them with a random sentinel, which would make two equal answers differ
  in bytes); the core carries them as untrusted text, and MCP marks every string as data.
