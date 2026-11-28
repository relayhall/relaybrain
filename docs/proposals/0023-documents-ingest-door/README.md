# Proposal: migration `0023_documents_ingest_door` (document door section 7, slice DD-4) — for the owner's ruling

**Not registered, not applied to any installed base, `0022_documents.sql` (`88d24e7782f06da42773bb3da00b9e3d83934ba55d44b953e2645a444f6f6340`) untouched.**
Every RelayBrain migration goes to the owner by SHA-256 before it merges (`E454`).

- `0023_documents_ingest_door.sql` — sha256 `9d444892b353970a31ddb9030e6495df2bb03b590b6e8be76b2055c1bdbf5f51`
- `provision-documents-ingest.sql` — sha256 `0d4127405244297f613610482ed3ab4d7e0ee4a6e46903d57a733fce0d3b603c`

Round 2 (review 29936d7e) supersedes the round-1 files (`4a2ec30c…d959` and `77bf82d8…fe39`), which were never approved, and
the first round-2 files (`df8dfaa6…094b` and `c887d319…a2d0`), which added no read revalidation (item 4 below).

## Why this forward migration is needed

In `0022_documents.sql`, `rb_documents.document_door()` permits `INSERT`/`UPDATE` on `rb_documents.documents` only to
`relaybrain_governor` (and on `UPDATE`, only `tombstoned`, `review_paused`, `released_sha256`) or to the table owner
during an open erasure (`rb_erasure.covers_ref`). `relaybrain_ingest` holds no direct table privileges on
`rb_documents.documents` (`provision-documents.sql`, `tests/test_store_roles_live.py`).

Post-commit digestion (`DD-4`, design sections 7.5 and 16) runs as `relaybrain_ingest`: it must read the current
state of the document its job names and record the digestion outcome (`digestion_state`, `review_paused`,
`quarantine_sha256`, `quarantine_length`, `derived_ref`, `derived_sha256`, `enriched_by`, `page_count`) without direct
table privileges and without touching the ownership, compartment, release or commitment columns.

## What the ruling accepts

1. `rb_documents.ingest_candidates(uuid, text)` (`SECURITY DEFINER`, `STABLE`, `search_path = pg_catalog`): the
   deployment's digestion candidates, or only the one named by the second argument: live (head and row not tombstoned),
   not erased, no erasure open, **not paused**, and `digestion_state = 'queued'` or (`'quarantined'` with
   `released_sha256` set). It returns what the worker needs (ref, compartment, content sha256, title, byte length, media
   type, page count, state, pause, commitments) and **not** `original_filename`.
2. `rb_documents.record_digestion(uuid, text, text, boolean, text, integer, text, text, text, integer)`
   (`SECURITY DEFINER`, `search_path = pg_catalog`): validates the outcome, locks the head (`FOR KEY SHARE`) and the row
   (`FOR UPDATE`), and then:
   - returns `false` without writing when the document is retired, erased, has an erasure open, **or is not a
     digestion candidate now** (the same predicate as 1.), so a finished document's commitments are never rewritten;
   - refuses (`42501`) any outcome that would turn `review_paused` from true to false: only the governor's owner
     review-release lifts a pause (design 7.5);
   - on a released document, accepts `done` only when the published text is the released one: the derived commitment
     equals `released_sha256` for a binary original, the original's own `content_sha256` for a text original
     (`23514` otherwise); different output can only be quarantined again (paused, new commitment);
   - admits `derived_ref`/`derived_sha256` only with `done` on a binary original (`derived_ref = ref || '.text'`); a
     text original never carries them (design 2.1), and no `absent:*` or `quarantined` outcome does (`23514`);
   - writes through the door clause of 3. under the transaction-local marker `rb_documents.ingest_door =
     '<deployment>/<ref>'`, and clears the marker.
3. `rb_documents.document_door()` replaced with one added clause: the table owner may `UPDATE` exactly the row the
   transaction-local marker names, while `deployment_id`, `ref`, `compartment_id`, `owner_account`, `captured_by`,
   `authority`, `project_id`, `task_id`, `media_type`, `byte_length`, `original_filename`, `probe_verdicts`,
   `released_sha256`, `tombstoned`, `erased` and `created_at` stay unchanged and the row is live and not erasing. The
   governor and erasure clauses are unchanged from 0022.
4. `rb_documents.native_readable_refs(uuid, uuid, text[])` (`SECURITY DEFINER`, `search_path = pg_catalog`): the
   capability-mode read revalidation (design 9.1; DD-2 review N1). The native login's bound reads (`rb_access.native_head`,
   `rb_lexical.search_refs`/`search_chunk_refs`, `rb_model.search_projections`) know nothing of `rb_documents`, and DD-4's
   quarantine is what makes a paused original reachable. The function answers which of the given references may be read
   now: a reference that does not name a document passes; `doc/<32 hex>` and its `.text` pass only while the original
   row and head are live, the row is not paused or erased, and the head read and the original head sit in the original's
   Compartment. It refuses (`42501`) a caller whose `session_user` is not bound to (deployment, chain) in
   `rb_access.native_logins`, like every native capability, and more than 1000 references (`22023`). The source drops
   what it does not return from every capability-mode search hit and answers a get of it as an absent reference.
5. `provision-documents-ingest.sql`: `USAGE` on schema `rb_documents` and `EXECUTE` on the **two** functions of 1. and
   2. to `relaybrain_ingest`, and `USAGE` + `EXECUTE` on the function of 4. to `relaybrain_native` (no table grants).

`rb_documents.admit_derived_head(uuid, text, uuid)` is **not** part of this proposal: it was ratified in
`0022_documents.sql`, and 0023 only requires that it exists (its preflight refuses to apply otherwise).

## How it is proven

- `tests/test_dd4_ingest_door_live.py` (disposable PostgreSQL 16): the four rules of 2., the candidate predicate, the
  door clause and the read revalidation of 4. (including the production get of a paused original), each as the real login.
- `scripts/dd4_0023_mutation_proof.py`: fourteen single-guard mutants of `0023_documents_ingest_door.sql` itself, each
  applied to a fresh database and required to fail that suite.
