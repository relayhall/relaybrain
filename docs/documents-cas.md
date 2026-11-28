# Document door, slice DD-1: the documents schema and the shared CAS writer

Authority: the ratified document-door design, sections 2, 6, 10 and 16 (row DD-1). This slice ships the store side
only: no Governor document kind (DD-2), no digester (DD-3), no digestion jobs (DD-4) and no core routes (DD-5).

## Migration 0022_documents

Registered as version 22 at its approved sha256 (`migrations.REGISTRY[22]`, `sql/registry.json` "22"); the file was
named 0021 when approved and its bytes (including the 0021 wording of its own messages) are unchanged. Version 21 is
the note door's proposal byte_length migration (`0021_proposal_byte_length`), registered below it, so nothing is
reserved and `relaybrain-pg-migrate upgrade` applies 21 before 22. While 21 was reserved and not registered, the
runner held 22 (`migration_runner.reserved_hold`: `upgrade` stops below a reserved version, `--target` above it is
refused, `status` lists what is above it under `held`), so 22 could not be applied ahead of 21. It adds:

- `rb_documents.documents` (one row per original, no text sample) and `rb_governor.document_proposals`;
- `CHECK (byte_length <= 16777216)` on `rb_content.objects` (closes U1; refused before applying if a row is larger);
- the single door widened: `relaybrain_governor` writes `doc/<32 hex>` originals (create, retire) and may only
  tombstone a `doc/<32 hex>.text` head; `relaybrain_ingest` inserts a derived head only for a live, unpaused,
  unerased original in the same compartment (`rb_documents.admit_derived_head`); nobody else writes either pattern;
- the erasure path extended with a `documents` step (between `notes` and `revisions`): erasing an original erases its
  derived head, revisions, chunks, keyword rows and projections, and redacts the document row to its commitments;
- three SECURITY DEFINER helpers for the erasure login: `committed_digests()`, `orphan_referenced(text)` and
  `record_cas_event(...)` (ledger receipts and anomalies).

Grants: `deployment/target-roles/provision-documents.sql`, run after `provision-governor.sql`.

## The CAS layout and the one writer

`cas_files.cas_path(root, digest)` = `<root>/sha256/<h[0:2]>/<h[2:4]>/<h>`: files 0400, directories 0700. Both writers
(`blobstore.CasWriter.put` for the ingest worker and the notes door, `CasWriter.commit_staged` for documents) and the
vector-blob store write there and nowhere else. Every reader opens through `cas_files.open_cas_file`: the sharded path,
else a legacy flat `<root>/<digest>` file written before this layout. The erasure executor and `discard` remove both
locations. Existing flat files therefore keep working; nothing moves them (see "Before deploying").

`commit_staged` (design 6.1) links a staged upload into the CAS under the per-digest advisory lock
`erasure.cas_lock_key(digest)`, taken at SESSION level so it is held from before the link until after the COMMIT, and
runs the caller's database work in one transaction. If anything up to and including the COMMIT fails, a file this call
created is unlinked while the lock is still held; a file it found (dedupe, re-hashed first) is never unlinked; a file
under the digest's name with other bytes is an `anomaly` and is left for the operator. After the COMMIT it releases the
lock, removes the staged name and reads the file back through `native.hydrate` (`commit_unverified` on mismatch).
The rollback unlinks only the inode this call linked (read with `lstat` right after the link): if the staged name was
replaced between the hash and the link, the call refuses and that link is removed too.

## Operator commands (`relaybrain cas ...`)

All three read the libpq connection string from a file (`--conninfo-file`), never from the command line.

| command | what it does | deletes |
|---|---|---|
| `reconcile --cas-dir D --conninfo-file F [--report-out R]` | lists files with no `rb_content.objects` row (`orphan_files`; a file changed in the last 10 minutes is `skipped_in_flight`) and rows with no file (`missing_files`); the report goes outside the CAS directory | nothing |
| `scrub --cas-dir D --conninfo-file F [--report-out R]` | re-hashes every file against its name; a mismatch is an `anomaly` ledger event; exit 1 on any mismatch or unrecorded anomaly | nothing |
| `reclaim --cas-dir D --conninfo-file F --report R` | as the erasure login only: for each orphan of a reconcile report of this root, under its session-level lock, re-checks that nothing references it and that it is older than the report, COMMITS a `reclaim` ledger receipt, then (lock still held) unlinks it | the reported, still-unreferenced orphans |

Design 6.2 asks for reconcile at start and daily and the scrub weekly; scheduling them belongs to the deployment
(DD-8).

An orphan in the sharded layout is removed only by `reclaim` (design 6.2), whichever writer left it: a document commit
killed after its link, or a `put` or vector-blob write killed inside its transaction. The ingest worker's own per-cycle
scrub (`CasWriter.scan` and `CasWriter.scrub`, default store N5) keeps its pre-DD-1 scope, the legacy flat layout
`<root>/<h>`: it never lists anything under `<root>/sha256/` and, handed a digest, unlinks only the flat path. A
stray `.tmp-*` file that a killed `put` leaves in a shard directory is likewise not removed by it.

## Knobs (`documents` block of the API configuration)

`max_bytes` (default 10 MiB, 1-16 MiB), `min_free_bytes` (2 GiB, at least 1 GiB), `daily_bytes` (1 GiB),
`max_open_proposals_per_account` (8), `max_staged_bytes_per_account` (128 MiB, at least `max_bytes`),
`max_staged_bytes_global` (512 MiB, at least the per-account value), `digest_timeout_seconds` (1800), `ocr` (true),
`erasure` (false: when true the native source declares the erasure kinds `["note", "document"]`, DD-7; set it only
after the core accepts the document kind, docs/erasure-signed-orders.md).
A value out of bounds refuses start. DD-2 and DD-4 consume them.

## Before deploying

- The design assumed no CAS file existed before DD-1. The notes door and the ingest worker have since written files in
  the flat layout; readers find them through the fallback. Count them on each environment before deploying
  (`reconcile` reports `legacy_flat_files`).
- The document categories `relaybrain:document` and `relaybrain:document-text` are declared by the native source.
