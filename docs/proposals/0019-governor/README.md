# Proposal: migration 0019_governor (default store N4) — for the owner's ruling

**Not registered, not applied to any installed base.** The ratified default store design (section 8.1 [C6], build
row N4) moves the Governor's `write_proposals`, `write_jti` and write ledger to PostgreSQL when the Governor writes to
the native store; the notes design v1.2 (section 4.1) names the schema `rb_governor`. RelayBrain migrations go to the
owner before merge, so this file is a proposal: it proposes number 19 (the next free version) and is NOT reserved in
`migrations.RESERVED` (the migration runner's live suite registers a synthetic next version to drill its failure
paths, which a reservation would refuse); the ruling reserves or registers the number. This directory is the migration, written out for the ruling:

- `0019_governor.sql` — the migration, exact SQL;
- `provision-governor.sql` — its role provisioning (one new login, `relaybrain_governor_reader`, and the state-table
  rights of the existing `relaybrain_governor`);
- `tests/test_governor_native_live.py` applies both files to disposable databases; `tests/test_governor_native.py` pins
  that it is neither reserved nor registered; `scripts/governor_native_mutation_proof.py` removes each guard (Python and SQL) and requires the
  named test to go red.

On registration the two files move, byte-identically, into `src/relaybrain/foundation/postgres/sql/` and
`deployment/target-roles/`; the registry, `sql/registry.json` and a schema snapshot gain version 19; the store-roles
census (`tests/test_store_roles_live.py`) classifies the `rb_governor` tables; `pg_live.STORE_PROVISIONING` runs the
provisioning file.

## What the ruling would accept

1. **Proposal metadata in PostgreSQL** (`rb_governor.proposals`): ids, the subject and account, the note ref chosen by
   the store (`note/<32 hex>`), hashes, the note type and title (the title is the head's title at commit), the
   relay-side target compartment id and kind, the store compartment, the task and project, the expected revision and
   head version (update), the declared basis (refs and compartment ids), the preview digest, the generation, times and
   status. **Never the note body**: the rendered bytes of an open proposal stay in process memory (RB-11 C.1), so a
   restart answers `proposal_expired`. A proposal's identity is immutable, its status moves forward only (open ->
   committed | refused | unverified; committed -> unverified when the read-back fails after the write), a closed
   proposal keeps its digest, and rows are never deleted or truncated.
2. **The replay set** (`rb_governor.jti`), kept to `exp + 10 s` (RB-11 C.3): the write login may delete expired rows.
3. **The write ledger** (`rb_governor.ledger`): kind `write`, schema 1, the closed enums of `Control.check_write_event`,
   one hash chain per deployment (`hash = sha256(prev_hash || body)`), appended only through
   `rb_governor.append_event`, append-only for every role (update, delete and truncate refused).
4. **Two definer functions**: `store_compartment(deployment, kind, stable_id)` (an active personal or project
   compartment, or the fixed shared area, by stable id; ids only) for the write login (at propose and again inside the commit), and `note_head(deployment,
   ref)` (one note's head, its compartment's kind, stable id and state, the note row's owner, and whether an erasure
   was ever opened for it) for the read login. Neither login reads an authority, lifecycle or grant table.
5. **A second login**, `relaybrain_governor_reader`: EXECUTE on `note_head` only, nothing else. The read-back and the
   update's stored-note read use it; the write login is never the read login (RB-11 N6), checked by the session user
   at every connection.

What it does not touch: every registered migration, the note door of 0017, the erasure path (0014, 0017, 0018), the
lifecycle functions and their 13-key record (owner ruling E438(4): the Governor reads `shared_writers` from the relay's
own lifecycle store), the read paths.

## Questions for the ruling

- The number 19 and the file as written (sha256 recorded in the review receipt).
- Whether the title belongs in the proposal row (it is the head's title at commit; the alternative keeps it in process
  memory beside the bytes, so a restart loses it with them).
