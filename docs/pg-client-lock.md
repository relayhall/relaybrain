# PostgreSQL client lock (default store N1, design C4)

Design: the ratified default-store design, section 7.1 [C4]. Ratifying [C4] is the ruling for this
repository and every environment built from it; it supersedes, for the repository, the DEV-only
estate-venv decision recorded in `docs/dev-pg-candidate.md` as D5 and gate G2 (that document is frozen by
its candidate manifest and is not edited; its G2 text is the record of the prepared candidate as it was).

## What is locked

| Distribution | Version | Licence | Files hashed in requirements-ci.txt |
|---|---|---|---|
| psycopg | 3.3.6 | LGPL-3.0-only | 2 (wheel, sdist) |
| psycopg-binary | 3.3.6 | LGPL-3.0-only | 66 (every platform wheel on PyPI) |
| psycopg-pool | 3.3.3 | LGPL-3.0-only | 2 (wheel, sdist) |

- `requirements-ci.txt` goes from 75 to 78 pinned packages; `dependency-policy.json` from 76 to 79
  distributions (the design's figures for the binary variant). `typing-extensions` (needed by both) was
  already locked. `relaybrain[pg]` names the three.
- **Policy.** A new `licence_exceptions` block in `dependency-policy.json`: per distribution the version,
  the SPDX licence, the sha256 of the licence file inside the wheel and the basis. `scripts/audit_licenses.py`
  admits a distribution outside `allowed_licenses` only when its name has an entry and its installed
  version, its `License-Expression` (and `License`, when present) and every listed licence file match;
  it refuses an exception for an allowed licence, for an unlocked distribution or version, or beside a
  metadata override. `allowed_licenses` is not widened: LGPL on any other distribution, or on another
  version of these three, still fails (`tests/test_license_gate.py`).
- **Notices.** NOTICE names the exception and offers the corresponding source (the PyPI sdists of
  psycopg 3.3.6 and psycopg-pool 3.3.3, and psycopg-c 3.3.6, of which psycopg-binary is the compiled
  form, each with its sha256). The LGPL-3.0 and GPL-3.0 texts ship in `relaybrain/licenses`; the shipped
  LGPL text is byte-identical to the `LICENSE.txt` each of the three wheels carries (sha256 e3a994d8…,
  asserted by `tests/test_client_lock.py`).
- **SBOM.** `scripts/build_sbom.py` adds every native library psycopg-binary bundles under
  `psycopg_binary.libs/`, read from the installed distribution's RECORD, with its sha256 and the wheel it
  came in, and asserts no licence for them (see "Bundled native libraries").
- **Installed set equals the lock.** `scripts/check_venv_lock.py`, run by an environment's own
  interpreter, compares installed distributions with `requirements-ci.txt` (PEP 503 names, extras
  ignored, only `relaybrain` itself allowed beyond the lock). CI runs it after installing the wheel; the
  DEV unit venv is checked the same way when it moves to the locked set.

## The variant measured: pure Python over the OS libpq

`scripts/measure_pg_client.py` was run three rounds per variant against one disposable PostgreSQL 16.15
(postgres:16, its own Docker network), in two identical `python:3.11-slim` containers (Python 3.11.17, the
DEV estate's interpreter line): one with the locked psycopg + psycopg-binary + psycopg-pool, one with
psycopg + psycopg-pool and `PSYCOPG_IMPL=python` over the Debian `libpq5` package. Medians, lane run of
21 Oct 2026:

| Measure | psycopg-binary (C, bundled libpq 18.0.6) | pure Python + OS libpq5 17.11 |
|---|---|---|
| import psycopg + psycopg_pool | 89.0 ms | 89.5 ms |
| new connection (no TLS) | 4.53 ms | 5.05 ms |
| one-row round trip | 98 µs | 127 µs |
| 100,000-row fetch (int, text, timestamptz, uuid) | 292 ms | 1,097 ms (3.8x) |
| 1 MiB bytea fetch | 4.37 ms | 4.72 ms |
| pool checkout + `SELECT 1` | 271 µs | 319 µs |
| installed footprint | 19.5 MiB (C extension + 15 bundled libraries) + 2.1 MiB psycopg | 2.1 MiB psycopg + 3.9 MiB of 10 OS packages (`libpq5`, `libgssapi-krb5-2`, `libkrb5-3`, `libk5crypto3`, `libkrb5support0`, `libcom-err2`, `libkeyutils1`, `libldap2`, `libsasl2-2`, `libsasl2-modules-db`) |
| locked Python distributions | 78 pinned / 79 in the policy | 77 / 78 |

The same binary variant on the lane host (Python 3.12.3, through a published loopback port) measured
5.78 ms per connection, 289 µs per round trip and 274 ms per 100,000 rows: the port-forward adds round-trip
latency, the row-decoding cost is the client's.

**Choice: psycopg-binary (the locked set above).**
- Every byte the runtime loads is in the hash-pinned lock. The libpq variant moves libpq and nine
  libraries below it into the host's or image's package manager, outside the lock and outside the licence
  audit, and needs an OS package install on every host: on DEV that is a root package change on the AI
  host for two host units, in CI an `apt-get` in the job.
- Row decoding is 3.8 times faster with the C implementation; round trips 23 % faster. Single-row latency
  barely matters for the store; ingestion, re-embedding catch-up and exports read many rows.
- It is what the prepared DEV candidate already runs (the estate venv was installed from psycopg-binary
  wheels under G2), so moving DEV's units to the lock changes versions (3.3.5 to 3.3.6), not the variant.
- Cost, stated: psycopg-binary bundles 15 native libraries (below), two of them under LGPL-2.1 terms
  (libxcrypt's `libcrypt`, `libkeyutils`) by their upstream projects, plus OpenSSL, MIT Kerberos, OpenLDAP,
  Cyrus SASL, PCRE and libselinux. The libpq variant would have the same libraries from the OS instead.
- Reversible: the pure-Python variant needs no code change (`PSYCOPG_IMPL=python`, drop
  `psycopg-binary` from the lock and the exception block, install `libpq5`, and list the OS package in the
  SBOM); the design's figures for it are 77 and 78.

## Bundled native libraries (psycopg-binary 3.3.6, manylinux x86_64)

Read from the installed distribution (`psycopg_binary.libs/`); the SBOM carries each file's sha256.
The names identify the upstream projects; their licences are noted from those projects, not asserted by
the audit, and are reviewed in the licence and hygiene pack (design N8).

| File | Library (upstream) |
|---|---|
| libpq-e9b5c9ac.so.5.18 | PostgreSQL client library 18 |
| libssl-8bd944e8.so.3, libcrypto-2d1629ee.so.3 | OpenSSL 3 |
| libgssapi_krb5-497db0c6.so.2.2, libkrb5-fcafa220.so.3.3, libk5crypto-b1f99d5c.so.3.1, libkrb5support-d0bcff84.so.0.1, libcom_err-2abe824b.so.2.1 | MIT Kerberos 5 |
| libldap-7c3a4b12.so.2.0.200, liblber-a44a5afb.so.2.0.200 | OpenLDAP |
| libsasl2-84219a89.so.3.0.0 | Cyrus SASL |
| libkeyutils-dfe70bd6.so.1.5 | keyutils |
| libcrypt-bc2db45e.so.1 | libxcrypt |
| libpcre-9513aab5.so.1.2.0 | PCRE |
| libselinux-0922c95c.so.1 | SELinux userspace library |

