# RelayBrain Threat Notes & Trust Boundaries (`N8`)

This document summarises the operational trust boundaries, privilege surfaces, and residual risks across the Solo-Compose (`--profile solo-compose`) and systemd host-unit (`--profile host-units`) profiles (DS §13 `N8`, D1 §3–§5, DD §7.3, §10).

## 1. Host Clock Daemon (`relaybrain-clockd`): `SO_PEERCRED` + `boot_id` + `time-ns` (`D1 §3.1`, `A1`, `A2`)

- **Boundary**: The RelayBrain API replica requires monotonic and wall-clock evidence bound to the local PostgreSQL primary's clock domain before admitting read or write operations.
- **Controls**:
  - In `solo-compose`, `relaybrain-clockd` runs on the Linux host as a non-login service account (`PUID:PGID`, `SupplementaryGroups=docker`) listening on a mode `0600` Unix domain socket in a `0700` directory.
  - Every `begin`/`end` exchange checks `SO_PEERCRED` on both sides: `clockd` verifies the caller's UID equals its own service UID and that the caller's `/proc/<pid>/ns/time` and `/proc/<pid>/ns/time_for_children` carry zero monotonic/boottime offset (`/proc/<pid>/timens_offsets`), refusing any shifted or mismatched time namespace (`peer_domain`).
  - `clockd` verifies the PostgreSQL primary container's identity once per process via installer labels, `boot_id`, postmaster start timestamp, and `/proc/<postgres_pid>/ns/time`, and invokes the SHA-256-pinned static `clock_probe` helper (`modes == 0`, read-only `adjtimex`).
  - In `host-units`, `SupplementaryGroups=docker` is disclosed to the operator (`--accept-docker-group`) as a root-equivalent host privilege required to inspect the local primary container.

## 2. Core-to-Source Channel: Per-Service Pinned TLS Leaf Certificate (`D1 §3.5`)

- **Boundary**: RelayHall Core dials private RelayBrain endpoints over HTTPS without weakening Node's default trust store (`NODE_EXTRA_CA_CERTS` is never used, and test-only `trustAnchors` remain unreachable in production).
- **Controls**:
  - Registration bundle format `rh.knowledge-source.registration/2` records both `certificatePem` and `certificateSha256`. Core recomputes the SHA-256 over the DER encoding of `certificatePem` and refuses registration on any mismatch.
  - A registered private source is permanently bound to `trust: pinned`, dialling with `ca: [certificatePem]`, `agent: false` (no TLS session reuse), full SAN hostname/IP verification, and strict validity-window enforcement.
  - Certificate rotation requires an explicit administrator step-up action (`knowledge.source.certificate_replace`) with console fingerprint confirmation (`relaybrain doctor` warns 30 days prior to `notAfter`).

## 3. Document Digester (`relaybrain-digest`): Per-Slot UID + `SCM_RIGHTS` + No-Store-Mount Sandbox (`DD §7.3`)

- **Boundary**: Document probing and digestion parse untrusted PDF, DOCX, and image bytes using native libraries (`libpdfium`, `pillow`, `lxml`, `tesseract-ocr`). A worker is assumed to be potentially compromisable by hostile input.
- **Controls**:
  - **No store or network access**: `relaybrain-digest` runs with `network_mode: none` (`PrivateNetwork=yes` in host units) and never mounts `/var/lib/relaybrain`, CAS, staging, configuration, or credentials (`InaccessiblePaths=` in host units).
  - **One file via `SCM_RIGHTS`**: The caller (`relaybrain-api` or `relaybrain-ingest`) verifies the supervisor's `SO_PEERCRED` UID and passes a single read-only file descriptor (`O_RDONLY`) over the Unix socket via `SCM_RIGHTS` along with a request ID.
  - **One fresh worker per request under a dedicated slot UID**: The supervisor (`CAP_SETUID`, `CAP_SETGID` only) forks and execs a one-shot worker under `DIGEST_UID_BASE + slot` (never the service UID that owns CAS or credentials) with `no-new-privileges`, all capabilities dropped, read-only root filesystem, `RLIMIT_AS` (512 MiB probe, 1.5 GiB digest), and an isolated 256 MiB per-slot tmpfs (`/work/<slot>`).
  - **Post-request kill and scrub**: On exit, timeout, or crash, the supervisor kills the worker's transient cgroup (`cgroup.kill`), verifies zero processes of the slot UID remain before scrubbing `/work/<slot>`, and retires the slot on any cleanup failure.

## 4. Journalled Erasure (`0014` / `0022`) & Non-Disclosing Dedupe Receipt (`DS §6.3`, `DD §10`)

- **Boundary**: Append-only triggers on content and document tables prevent arbitrary deletion; governed erasure must remove originals, derived text, chunks, lexical rows, and vector projections without creating a cross-Compartment existence oracle.
- **Controls**:
  - Erasure executes exclusively through the `0014_erasure` journalled executor extended by `0017_notes` and `0022_documents` (`rb_erasure.affected_tables()`, `step_order()`, `plan_of()`, `close()`).
  - Erasing a document clears content-derived columns (`original_filename`, `probe_verdicts`, `page_count`, `enriched_by`), marks `erased = true`, and erases its derived-text head, chunks, lexical rows, and vector projections in one deterministic order while preserving cryptographic commitments and tombstones. Quarantined derived text is never written to CAS or database rows.
  - **Non-disclosing dedupe receipt**: When an underlying CAS digest is still referenced by another live head in another Compartment, `0014` retains the shared CAS object until the last referencing head is erased. The requester's receipt states only that the record and its derived representations are erased and that *"no copy remains reachable through this record"*, never disclosing whether identical bytes exist in another Compartment. The administrator order view records `"bytes retained: referenced elsewhere"` without naming the referencing Compartment or record.

## 5. Optional ClamAV Scanner & Separate Signature Updater (`E1261`, `ATT-B10`)

- **Boundary**: When enabled (`clamav.enabled: true`), uploaded document files are scanned before commit at `PUT /knowledge/write/document/propose` by an external `clamd` daemon (GPL-2.0 separate program exception on record, never linked into RelayBrain).
- **Controls**:
  - **No network or store access on scanner**: `relaybrain-clamav` runs under its own UID (`64200`), all capabilities dropped, `network_mode: none` (`PrivateNetwork=yes`), and no RelayBrain store, staging, or credential mounts; the signature database is mounted read-only.
  - **Single `SCM_RIGHTS` read-only descriptor**: Governor verifies the scanner UID via `SO_PEERCRED` and passes one `O_RDONLY | O_NOFOLLOW` file descriptor via `zFILDES\0` + `SCM_RIGHTS`. Files exceeding `stream_max_bytes` record `not scanned: too large`.
  - **Fail closed**: If the scanner is enabled and unreachable, times out, returns an error, or fails `SO_PEERCRED`, the proposal is refused (`503 unavailable`) and never falls back open; a `FOUND` hit refuses `422 active_content` and removes staging bytes.
  - **Separate updater**: `relaybrain-clamav-updater` (UID `64201`) updates `/var/lib/clamav` with zero access to uploads, staging, CAS, credentials, or the scanner socket.
