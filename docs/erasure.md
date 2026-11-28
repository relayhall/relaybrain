# Tombstone inheritance, erasure, retention and backup exclusion (default store N2b)

Status: **private candidate, tested against a disposable PostgreSQL 16 + pgvector only.** Authority: the ratified
default store design, section 13 row N2b ("tombstone and ACL inheritance to revisions and chunks; erasure path for
`rb_content.objects` (F:106), `vector_artifacts`, chunks and projections (an owner-ruled migration replacing the
delete-refusing triggers with one journalled erasure path); VACUUM; retention and backup-exclusion policy"), section
2.3 R-d ("after authorized erasure, only commitments, tombstones and receipts remain, with no sensitive copies in
live systems or in newly written backups") and section 5 (the erasure row). N2b gates N4 and N5.

**The erasure migration is a PROPOSAL.** The design names it "owner-ruled"; no ruling of it exists. It is written
out in full with its review notes in `docs/proposals/0014-erasure/` and is **not registered**: the registry still
ends at 13, no schema snapshot exists for it, and `relaybrain-pg-migrate verify` refuses a database that carries it.
The executor and the drill below run against it on disposable databases only. Registering it (as `0014`, with its
snapshot, and its provisioning moved into `deployment/target-roles/`) is the owner's decision. The rollback
reconciliation verifier the design ties to N2b (design 6.3, `foundation-generations.md:111`; relaxing 0011's
`reconciled=false` CHECK) belongs to the same owner-ruled migration class and waits for the same ruling; it is not
built.

## 1. Tombstone and ACL inheritance (built; no schema change)

Revisions, chunks, lexical rows and projections carry no readability of their own. Every reader path reaches them
only through the reference's CURRENT head and admits them only while that head is not tombstoned, sits in an
active Compartment of the caller's scope, and matches the filter; a row of any other version is unreadable:

| path | where the rule is applied | proven by |
|---|---|---|
| lexical driver, capability mode (the production path: `runtime_pg_service` builds the native source with `capability_mode=True`, `runtime_pg` gives `LexicalDriver` the chain) | `rb_lexical.search_refs` (0008, SECURITY DEFINER, bound to `session_user` through `rb_access.native_logins`): join on the head's current version and hash; `NOT h.tombstoned`; `c.state='active'`; the scope | the four traps as the bound native login, which holds no SELECT on the lexical rows, heads or Compartments; mutants S1-S4 replace the function in the disposable database without one predicate each |
| lexical driver without a chain (`lexical.QUERY`) | the same predicates in the driver's own statement | the four traps; mutants L1-L4 |
| vector driver, exact and index paths (`vector_search.py`) | the same, in the same statement as the distance (N2) | the four traps on both paths; V1-V4 |
| get (`native.Source.hydrate` -> `final_access._head`) | the current head only; refused when tombstoned, its Compartment inactive or outside the scope; the bytes read are the current head's | three refusals and the current revision only; G1-G3 |

`tests/test_inheritance_live.py` proves it for four traps, each the nearest/only match of its own query (an
outside anchor over the raw tables shows it is armed): a head tombstoned with rows at the tombstone's own version
(only the tombstone predicate can hide them) and at the version before; a head moved to a Compartment outside the
scope (ACL narrowed) with rows at both versions; a Compartment disabled after publication; a stale revision under
a current one with other text. `scripts/erasure_mutation_proof.py` removes each guard from each path and requires
the matching test to go red. The registered 0008 file is never edited: the S mutants are applied to the disposable
database only, and the proof checks 0008's bytes unchanged.

Not covered: the store reader login itself holds SELECT on `revisions`, `chunks` and `projections` (N2's roles);
code running as that login could read a tombstoned reference's rows directly until they are erased. The drivers
never do.

## 2. The erasure path (proposal; executor built)

One erasure removes everything the store holds for one tombstoned reference. The journal row comes first:
`rb_erasure.open` writes the request and its plan (every revision id, every (fingerprint, input hash) artifact key
and every digest to remove). Then, in a fixed order, each step recorded in `rb_erasure.steps` before the next may
run (`foundation/postgres/erasure.py`, `Eraser.run`):

| step | what | runs as |
|---|---|---|
| lexical | `rb_lexical.entries` of the reference, every version | `run_step` (definer) |
| projections | `rb_model.projections` of every revision, every generation | `run_step` |
| chunks | `rb_model.chunks` of every revision | `run_step` |
| artifacts | `rb_model.vector_artifacts` of the plan that no remaining chunk or projection embeds; a shared one is retained and counted | `run_step` |
| revisions | `rb_content.revisions` of the reference | `run_step` |
| objects | `rb_content.objects` of the plan that no remaining row references; a shared one is retained and counted | `run_step` |
| head | the head stays tombstoned with its hash commitment; its title (content-derived) is redacted at a new version | `run_step` |
| cas | every unreferenced planned digest's CAS file removed, under a per-digest advisory lock | the executor, then `record_cas` |
| compact | the horizon wait and check (section 3), then `VACUUM (FULL, ANALYZE)` of the seven affected tables | `horizon`/`mark_horizon`, the table owner, then `record_compaction` |
| close | the database checks nothing of the reference is left but its tombstone and writes the receipt | `close` |
| statistics (after close, an operator act) | the statistics catalogs rewritten once the horizon has passed the compaction (section 4), journalled as the request's `statistics` row | `horizon`/`mark_statistics`, the database owner or a superuser, then `record_statistics` |

- **Crash and resume.** A database step deletes and records in one transaction, so it is either done and recorded or
  not done; each records its own transaction id (the horizon of section 3). The cas and compact steps act first and
  record after; a crash between the two repeats the action, which is idempotent. `Eraser.run` reads the journal and
  continues after the last recorded step; `open` is idempotent per request id (the operator's handle) and refuses a
  second open request for the same reference. A compaction refused for its horizon leaves the request open with
  every earlier step recorded; `run` resumes it.
- **One path.** The delete-refusing trigger functions of 0011/0012 (`vector_artifacts`, `chunks`, `revisions`) keep
  their triggers and messages and still refuse every UPDATE and every DELETE, except a DELETE of a row covered by the
  open request named in the transaction's `rb_erasure.request` setting, which only `run_step` sets. `projections` and
  `objects` (no delete trigger before; no login held DELETE) get the same rule, and all five refuse TRUNCATE. The rule
  binds every role including the table owner, who could still drop a trigger (the owner is the migration login, never
  a runtime one). The journal (requests, steps, horizon marks) is append-only.
- **The plan stays complete.** While a request is open the reference gets no new revision, chunk, projection or
  lexical row, and its head changes only by the redaction. The insert guard locks the head row (`FOR KEY SHARE`)
  before it looks for an open request, and `open` locks it `FOR UPDATE` before it writes the plan: a writer that got
  there first is waited for and lands in the plan; one that comes second waits for `open`, then reads the committed
  request (READ COMMITTED, the store writers' level) and is refused. Every database step and `close` also re-derive
  the plan from the reference and refuse any revision, artifact or digest outside it, so a row written behind every
  guard stops the erasure instead of leaving its bytes behind.
- **Who may run it.** `relaybrain_erasure` (LOGIN) holds USAGE on `rb_erasure` and EXECUTE on the path's twelve
  functions, nothing else (no table privilege, no DELETE anywhere). The compaction runs as the table owner because
  PostgreSQL 16 lets only a table's owner VACUUM it; the database then verifies it (section 3) instead of trusting it.
  Who decides that a reference is erased (the authorization of the redaction) is the caller's; this path executes it.
- **Shared bytes.** Content addressing shares bytes between documents: the same original, the same chunk text (one
  vector artifact). A digest still referenced by another row (a revision, an artifact, a lexical row, another head)
  is retained and counted in the receipt; its bytes belong to the other document too.
- **CAS writer condition (for N5).** The cas step holds `pg_advisory_xact_lock(erasure.cas_lock_key(digest))` while
  it re-checks references and removes files. The ingest worker's CAS writer must take the same key before it writes a
  file and commits the row referencing it; otherwise a new document with the same bytes could lose its file.

## 3. VACUUM, the xmin horizon and what stays where (measured)

Measured on PostgreSQL 16.15 + pgvector 0.8.7 with pageinspect (`get_raw_page` over every block), as an outside
anchor that reads the files' bytes whatever SQL visibility says:

| after | heap / TOAST pages | GIN (lexical) | HNSW (pgvector) |
|---|---|---|---|
| DELETE, commit | bytes present (dead tuples) | lexeme present | vector present |
| plain VACUUM | **bytes still present** (pruning compacts the page, the freed space keeps its bytes) | **lexeme still present** (the entry tree keeps the key) | vector overwritten (pgvector's vacuum zeroes a deleted element) |
| VACUUM FULL while an older snapshot is open | **bytes present in the NEW file** (a row deleted after that snapshot is copied) | **lexeme present** | present |
| VACUUM FULL once the horizon has passed the deletes | absent | absent | absent |

So the design's "runs VACUUM" is not enough for "not recoverable from the live tables", and neither is an
unconditional rewrite. A rewrite copies every row that is not dead, and a deleted row is not dead while any
snapshot taken before its delete committed can still see it: a long `pg_dump`, an idle-in-transaction session, a
prepared transaction, or a replication slot. A transaction id that is still running counts wherever it runs: an xid
at or before the deletes in ANY database of the cluster (a session that wrote something, even at READ COMMITTED
with no snapshot left, or a prepared transaction) is listed as running in every new snapshot of this database, the
rewrite's own included, so the rewrite keeps the deleted rows (measured: a holder of either kind in another
database of the same server made a rewrite carry the erased title, vector and lexeme). The compact step therefore:

1. waits, bounded (`horizon_wait_ms`, default 60 s, polled), until `rb_erasure.horizon` reports nothing at or
   before the deletes' xid (the newest of the seven steps' recorded xids):
   - no running transaction id at or before it anywhere in the cluster. The authority is the checking
     transaction's own snapshot: `pg_snapshot_xmin(pg_current_snapshot())` is the oldest xid still running in any
     database, prepared transactions included, read from the process array (`pg_stat_activity` is a statistics view
     that can lag). While it is at or before the deletes' xid, one `running_transactions` entry blocks, and the
     sessions (`backend_xid`) and prepared transactions of EVERY database holding such an xid are named beside it;
   - no snapshot of this database with an older `backend_xmin` (walsenders, which carry a standby's feedback xmin,
     included);
   - no replication slot with an older `xmin` or `catalog_xmin`.

   At the deadline it refuses ("compaction refused: ... still open after N ms: transaction ids at or before xid X
   still running in the cluster ..., session pid P (client backend, database D) ..."), records nothing and leaves
   the request open;
2. has the database check it again and record it: `mark_horizon` refuses while anything is left, else writes a
   row in `rb_erasure.horizons` with the evidence (phase, the xid, when, the snapshot xmin, how many sessions of
   every database, slots and prepared transactions it saw) and every affected relation's file at that moment;
3. checks the horizon again before each table and runs `VACUUM (FULL, ANALYZE)` on the seven affected tables, which
   copies the remaining rows into new files and rebuilds every index (the per-generation HNSW indexes included);
4. lets `record_compaction` verify it: a horizon mark must exist, the horizon (all three checks above) must
   still be clear after the rewrite, and every relation file that existed at the end of the deletes (each table,
   its TOAST table and every index) must have been replaced AFTER the latest mark. A rewrite done while an older
   snapshot was open is not accepted. The receipt carries the mark's evidence (`compaction.horizon`).

Why the check after the rewrite closes the xid class: an xid at or before the deletes' was assigned before the mark,
so if it ran during the rewrite it ran at the mark too (refused) or still runs at the record (refused). A snapshot
of another database that holds no xid does not hold this database's horizon and is not counted. The check is
conservative: a slot's `catalog_xmin`, a vacuum worker's snapshot and any old xid of any database hold it. One
window is left and stated in the receipt (residual 6): a physical standby connecting with `hot_standby_feedback`
can move a walsender's xmin back after the check; a rewrite in that moment can keep erased rows, and
`record_compaction` refuses only while that older xmin still holds. Cost: each affected table is rewritten under an
ACCESS EXCLUSIVE lock, reads included, for as long as the rewrite takes (it scales with the table, not the
erasure); several requests can share one compaction (each verifies its own mark). `tests/test_erasure_live.py`
keeps the measurements as tests: plain VACUUM leaves the GIN lexeme and the TOAST bytes; a rewrite under an older
snapshot of this database carries the title and the lexeme into the new files, and one under an older xid in
another database carries the title and the vector; `record_compaction` refuses all of them; the rewrite after the
horizon removes them.

## 4. Retention, backup exclusion and residuals

- **Retention.** No time-based expiry of content: originals, revisions, chunks and vectors are retained until an
  erasure (as MM-2 P1 for attachments). A tombstone hides content immediately (section 1); erasure removes it. No
  retention job removes rows; the erasure journal and its receipts are kept indefinitely (they hold hash commitments,
  counts, xids and positions, no content). Superseded revisions of a live document are retained like the current one.
- **Receipt.** `close` writes it into the request row: counts per step, retained shared counts, the erased digests
  (hash commitments), the compaction LSN with its horizon evidence and `statistics_xid`, the WAL position at close
  and the WAL settings (`checkpoint_timeout`, `max_wal_size`, `wal_keep_size`, `archive_mode`), the backup deadline
  (close time + the operator's `backup_retention_days`) and, when archiving is used, the archive deadline
  (`wal_archive_retention_days`), and the six residuals below.
- **Planner statistics (measured; a residual, not removed by the path).** ANALYZE (autovacuum runs it) samples
  column values into `pg_statistic`: the drill finds the erased title there before the erasure. The compaction's
  ANALYZE replaces the live statistics of the seven tables with values of the remaining rows (the drill checks
  `pg_stats` holds no marker after close; mutant X18 drops the ANALYZE and goes red), but the superseded
  `pg_statistic` rows stay in that catalog's pages until it is rewritten. Removing them takes `VACUUM (FULL)
  pg_catalog.pg_statistic, pg_catalog.pg_statistic_ext_data` after no snapshot older than the compaction is left,
  and PostgreSQL 16 lets only a superuser or the database owner vacuum a catalog (`pg_maintain` arrives in 17). The
  erasure path holds neither power, by design: the migration owner is NOSUPERUSER and does not own the database
  (provision.sql), and giving the path either would reach far beyond erasure. So it is stated, not hidden: the
  receipt names it with its bound, and `Eraser.rewrite_statistics(catalog, deployment, request)` is the operator act
  that removes it (a database-owner or superuser connection; it waits, bounded, until `rb_erasure.horizon` reports
  clear for `compaction.statistics_xid`; `mark_statistics` checks that in the database and records the statistics
  catalogs' files; the act rewrites both catalogs; `record_statistics` verifies that every one of those files was
  replaced after the check and journals the rewrite as the request's `statistics` row, which `rb_erasure.state`
  lists after the steps: the receipt itself is final, the row is its addendum and tells an auditor that residual 4
  is removed for that request). The drill runs it and then finds no marker in either catalog's pages. Census of the other catalogs that could hold
  column values: `pg_statistic_ext_data` (extended statistics: no `CREATE STATISTICS` exists on the store's tables,
  the drill asserts none, and the rewrite covers it anyway); `pg_attribute.attmissingval`, `pg_attrdef`,
  `pg_constraint` and index expressions hold constants of the migrations' DDL, not row values; `pg_largeobject` is
  unused; `pg_stat_statements` is not installed. Outside the database, PostgreSQL's own server log holds statement
  parameters only if the operator enables statement or parameter logging; RelayBrain does not.
- **Backup exclusion.** What a backup started after `closed_at` holds depends on its kind. A logical dump
  (`pg_dump`, which does not dump planner statistics) excludes the erased content: the rows are gone from the live
  tables and the CAS files from the store; the drill proves it with a data dump of every table of the store schemas
  (COPY, what a dump writes) and the CAS directory. A base backup (`pg_basebackup`) copies the relation files and the
  WAL written during the backup: it excludes the erased content except the planner-statistics residual until the
  statistics rewrite has run. A file-system or volume copy of the data directory (a VM or storage snapshot) also
  copies the WAL segments not yet recycled and the freed blocks, so it carries those residuals too. A backup written
  before `closed_at` may hold the content until the receipt's backup deadline.
- **Residuals (stated in every receipt, verbatim; `tests/test_erasure.py` checks the two lists are the same).**
  1. WAL written before close_lsn holds the erased rows until its segments are recycled and overwritten; archived
     WAL until archive_deadline
  2. backups written before closed_at hold the erased content until the backups deadline; a pg_dump or
     pg_basebackup started after closed_at excludes it except the planner statistics residual; a file-system or
     volume copy of the data directory also copies the WAL and freed-block residuals
  3. freed filesystem blocks of the relation files replaced by compaction and of the removed CAS files are not
     overwritten by RelayBrain
  4. planner statistics: superseded pg_statistic and pg_statistic_ext_data rows can hold sampled values of the
     erased rows until the database owner or a superuser rewrites those catalogs with VACUUM (FULL) once
     rb_erasure.horizon reports clear for compaction.statistics_xid, journalled as the request's statistics step;
     the live statistics were regenerated from the remaining rows
  5. the access-decision audit (rb_access.decisions) keeps the reference names it recorded: identifiers, not
     content, append-only by design
  6. a physical standby that connects with hot_standby_feedback during compaction can move the horizon back after
     the horizon check; a rewrite in that moment can keep erased rows, and record_compaction refuses only while
     that older horizon still holds

  The drill observes residual 1 with pg_walinspect (recycled segment files keep their old bytes until reused) and
  residual 4 before the statistics rewrite.
- **Restore.** Restoring a backup older than an erasure brings the erased content back. The S5 restore (N9) must
  re-apply every receipt newer than the backup, so the receipt list has to be kept beside the backup sets: not built
  here (N9).

## 5. Threat notes

- The `rb_erasure.request` setting is not a secret: any session can set it. It only matters to a session that can
  DELETE, which is the table owner; the guard is consistency against a stray DELETE, not a privilege boundary. The
  privilege boundary is the GRANT: no login holds DELETE on any table, and none may ever be given one.
- The insert and head guards are SECURITY DEFINER trigger functions (they read the journal and lock the head for the
  inserting login) with `search_path=pg_catalog`; they hold no other power.
- A CAS file is removed only when it is a regular file named by its digest inside the store directory; a link is
  refused and left in place.
- Erasure is heavy by design (section 3): an operator act, not a request-path operation. The horizon check makes it
  wait for long transactions rather than certify a rewrite that copied the erased rows.
- `horizon` reports blockers by pid, backend type, database name, slot name and xid, never query text; the
  running-transaction entry carries only the two xids it compared.

## 6. Proofs

- `tests/test_inheritance_live.py` (section 1): 18 tests, the four traps on every reader path, the lexical driver in
  both modes.
- `tests/test_erasure_live.py` (proposal applied to a disposable database), 18 tests: the runner verifies the
  operator build and refuses the unregistered proposal; the drill (a reference with three revisions in two
  generations, 768-dimension vectors TOASTed and indexed raw, lexical rows, CAS originals and RBV1 blobs,
  distinctive markers, ANALYZEd): every anchor sees every marker before, none after (pages of every store relation,
  a data dump of every store table, the CAS, the live planner statistics), the readers return nothing, the receipt
  carries counts, positions, deadlines, the horizon evidence and the six residuals, a shared artifact and blob stay
  (and are still seen by the anchor), the WAL residual is observed, and after the statistics rewrite the statistics
  catalogs' pages hold no marker and the request carries its statistics row; the horizon: an older snapshot, a
  snapshot taken between the deletes, an older xid, a prepared transaction and a logical replication slot each
  refuse compaction (executor and database), and so do an older xid and a prepared transaction in ANOTHER database
  of the same server; every refusal names its holder; a rewrite under the older snapshot, and one under the other
  database's xid, is shown carrying the markers and is not accepted (`record_compaction` checks again after the
  rewrite), the wait passes when the holder ends inside it, the statistics rewrite waits for snapshots older than
  the compaction and is journalled only after a rewrite that followed its check; writers racing open
  (in the plan, or refused, or stopping the next step); a document sharing its bytes keeps the other's bytes; plain
  VACUUM leaves residue and compaction is verified; a crash at each of the 22 points (inside and after each step,
  open and close) resumes to the same counts with every step recorded once; the guards; least privilege.
- `tests/test_erasure.py` (pure): the proposal is not registered, the executor's order and tables are the proposal's,
  the provisioning grants only USAGE and EXECUTE on the path, the receipt's residuals are section 4's verbatim, no
  rewrite before the horizon is clear and a bounded refusal when it never is, input refusals, CAS-file handling,
  control flow.
- `scripts/erasure_mutation_proof.py`: 42 mutants (15 inheritance guards across the four reader paths, 27 erasure
  guards in the executor and the proposal), each red on its named test, every file restored byte-for-byte and the
  registered 0008 unchanged. It is run by hand against a disposable server (README); CI runs the live suites, not
  the mutation proofs.
