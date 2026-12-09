# Optional ClamAV Scanner (`ATT-B10`, E1261)

RelayBrain supports an optional ClamAV antivirus sidecar at the document probe (`PUT /knowledge/write/document/propose`), **off by default**.

## Isolation model (§7)

- **Scanner (`relaybrain-clamav`)**: dedicated UID (`64200`), all capabilities dropped (`cap_drop: [ALL]`), `network_mode: none` (`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`), `read_only: true`, no store/staging/config/credential mounts, signature DB mounted read-only (`/var/lib/clamav:ro`).
- **Updater (`relaybrain-clamav-updater`)**: separate process and UID (`64201`), never mounts store, staging, credentials, or the scanner socket (`/run/relaybrain-clamav` is inaccessible). Writes signatures only to `/var/lib/clamav`, either from the signature mirror under an explicit operator egress rule (owner act, DS R-e) or offline signature import.
- **Licence separation (E1261 / §15)**: ClamAV is GPL-2.0 and runs strictly as separate OS programs over a Unix socket (`zFILDES\0` + `SCM_RIGHTS` single `O_RDONLY | O_NOFOLLOW` descriptor, `SO_PEERCRED` uid verified). RelayBrain images (`relaybrain`, `relaybrain-digest`) never link or bundle ClamAV.

## Probe verdicts (§7)

- **Off (default / `clamav.enabled: false`)**: uploads are not scanned; preview reports `malware: not scanned` (or legacy default `not scanned (no engine in this release)` when unconfigured).
- **On, clean**: `malware: clean (signatures of <YYYY-MM-DD>)` from `clamd` `zVERSION`.
- **On, above `stream_max_bytes` (default 25 MiB)**: `malware: not scanned: too large` (recorded in preview; upload proceeds).
- **On, malware detected (`FOUND`)**: proposal refused (`422 active_content`), signature name reported in refusal detail/scan, staged file removed, nothing committed.
- **On, unreachable / UID mismatch / error**: proposal refused (`503 unavailable`), never falls back open.
