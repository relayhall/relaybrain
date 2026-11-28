# Source Offer & Third-Party Licence Attribution (`N8`)

This document accompanies `NOTICE` and `deployment/sbom/source-offer.json` (DS §10, D1 §5, DD §7.2).

## 1. LGPL-3.0-only Written Source Offer (`relaybrain` Wheel & Container Image)

`psycopg`, `psycopg-pool`, and `psycopg-binary` are admitted unmodified under `LGPL-3.0-only` via the `licence_exceptions` block of `dependency-policy.json` (design C4). The GNU Lesser General Public License 3.0 (`LGPL-3.0.txt`) and the GNU General Public License 3.0 (`GPL-3.0.txt`) ship inside `relaybrain/licenses`.

The corresponding source distribution of each LGPL-3.0-only package (psycopg 3.3.6, psycopg-pool 3.3.3, psycopg-binary 3.3.6) is mirrored beside every redistributed `relaybrain` container image or offline bundle:

| Distribution | Version | Licence | Corresponding Source Tarball | SHA-256 | Licence File SHA-256 |
|---|---|---|---|---|---|
| `psycopg` | `3.3.6` | `LGPL-3.0-only` | `psycopg-3.3.6.tar.gz` | `c081f2250df751a943036e42db6df4571c66cd0aabe8291a7a506512b12007d2` | `e3a994d82e644b03a792a930f574002658412f62407f5fee083f2555c5f23118` |
| `psycopg-pool` | `3.3.3` | `LGPL-3.0-only` | `psycopg_pool-3.3.3.tar.gz` | `df87b5d9d0ad7db37f6cdad4fa8ce113d250f5997f6db38e9a99192fb67f9e1d` | `e3a994d82e644b03a792a930f574002658412f62407f5fee083f2555c5f23118` |
| `psycopg-binary` | `3.3.6` | `LGPL-3.0-only` | `psycopg_c-3.3.6.tar.gz` | `29c568426ad61c1b702c7d73505c43ca2c9fc5d97a8431d8d9049e731e319ff8` | `e3a994d82e644b03a792a930f574002658412f62407f5fee083f2555c5f23118` |

## 2. MPL-2.0 Source Pointers (`relaybrain-digest` Container Image)

`certifi` (certifi 2026.10.18) and `tqdm` (tqdm 4.70.1) are admitted unmodified in `dependency-policy.digest.json` (and mirrored at `deployment/digester/dependency-policy.digest.json`) under Mozilla Public License 2.0 section 3.2(a):

| Distribution | Version | Licence | Upstream Source Pointer | Pinned Wheel SHA-256 | Licence File SHA-256 |
|---|---|---|---|---|---|
| `certifi` | `2026.10.18` | `MPL-2.0` | `https://pypi.org/project/certifi/2026.10.18/` | `73191c47aaa79da394e8fee2dbc2ec827432cab56311122c9e47abf79e390f62` | `e93716da6b9c0d5a4a1df60fe695b370f0695603d21f6f83f053e42cfc10caf7` |
| `tqdm` | `4.70.1` | `MPL-2.0 AND MIT` | `https://pypi.org/project/tqdm/4.70.1/` | `c293e525e6fef9c20e8728fd4612df02a0aa31bb5fe91ecd93e123b1b7bffa73` | `fcff87c3a47ce8028a8512aa182d4fcf0ad1c90544ee75cf9b343684cac194de` |

## 3. Bundled Native Libraries Review (`deployment/sbom/native-libraries-review.json`)

Every native shared library bundled inside a locked wheel is recorded with its SHA-256 and reviewed SPDX licence in `deployment/sbom/native-libraries-review.json`:

- **`psycopg-binary 3.3.6` (`psycopg_binary.libs/`)**:
  - `libpq-e9b5c9ac.so.5.18` (`adee4abe45a36e8f147b15e08aceca893c255dfd4133a047884807931ca8046d`): PostgreSQL 18 client library (`PostgreSQL`).
  - `libssl-8bd944e8.so.3` and `libcrypto-2d1629ee.so.3`: OpenSSL 3 (`Apache-2.0`).
  - `libgssapi_krb5-497db0c6.so.2.2`, `libkrb5-fcafa220.so.3.3`, `libk5crypto-b1f99d5c.so.3.1`, `libkrb5support-d0bcff84.so.0.1`, `libcom_err-2abe824b.so.2.1`: MIT Kerberos 5 (`MIT`).
  - `libldap-7c3a4b12.so.2.0.200`, `liblber-a44a5afb.so.2.0.200`: OpenLDAP (`OLDAP-2.8`).
  - `libsasl2-84219a89.so.3.0.0`: Cyrus SASL (`BSD-4-Clause-UC`).
  - `libpcre-9513aab5.so.1.2.0`: PCRE (`BSD-3-Clause`).
  - `libselinux-0922c95c.so.1`: SELinux userspace (`LicenseRef-Public-Domain`).
  - `libcrypt-bc2db45e.so.1` (`libxcrypt`, `https://github.com/besser82/libxcrypt`) and `libkeyutils-dfe70bd6.so.1.5` (`keyutils`, `https://git.kernel.org/pub/scm/linux/kernel/git/dhowells/keyutils.git`): `LGPL-2.1-or-later` unmodified dynamic shared libraries.
- **`cryptography 50.0.1`**:
  - `cryptography/hazmat/bindings/_rust.abi3.so` (`3d6423664bffe926fd91d1913d1c5ddda5c31ee7ff1cae06fc8b71c47c9501a1`): `Apache-2.0 OR BSD-3-Clause`.
- **`pypdfium2 5.14.0`**:
  - `pypdfium2_raw/libpdfium.so` (`fd4de9f91f183476d04b1bc3fd17dacd95aba349c55d2c376512d95e082b441e`): Chromium PDFium (`Apache-2.0 AND BSD-3-Clause AND FTL AND ICU AND MIT AND IJG AND BSD-2-Clause AND Libpng AND Zlib`).
- **`pillow 12.3.0` (`pillow.libs/`)**:
  - 18 shared codec libraries (`libXau`, `libavif`, `libbrotlicommon`, `libbrotlidec`, `libfreetype` elected under `FTL`, `libharfbuzz`, `libjpeg`, `liblcms2`, `liblzma`, `libopenjp2`, `libpng16`, `libsharpyuv`, `libtiff`, `libwebp`, `libwebpdemux`, `libwebpmux`, `libxcb`, `libzstd`).
- **`lxml 6.1.3`**:
  - `lxml/etree.cpython-312-x86_64-linux-gnu.so` (`857d4774abd3ac4382f2de2e0e8e38d4e5bdbd18afb88781b6405cefee6fa02a`): `BSD-3-Clause AND MIT AND Zlib AND LGPL-2.1-only` (`libxml2`/`libxslt`/`libexslt` `MIT`, `zlib` `Zlib`, `libiconv` `LGPL-2.1-only` `https://www.gnu.org/software/libiconv/`).

## 4. Per-Image CycloneDX 1.6 SBOM Inventory (`deployment/sbom/`)

- `deployment/sbom/sbom.wheel.json` — `relaybrain` wheel + 16 reviewed native libraries.
- `deployment/sbom/sbom.relaybrain.json` — `relaybrain` Solo-Compose image (`deployment/solo-compose/Dockerfile`) + Debian bookworm-slim runtime packages.
- `deployment/sbom/sbom.clockd.json` — `relaybrain-clockd` host service and static C helper `scripts/clock_probe.c` (`MIT`).
- `deployment/digester/sbom.digest.json` (mirrored at `deployment/sbom/sbom.digest.json`) — `relaybrain-digest` container image (`Dockerfile.digest`) + `tesseract-ocr` and `tesseract-ocr-eng` (`Apache-2.0`).
- `deployment/sbom/sbom.pgvector.json` — digest-pinned `pgvector/pgvector:0.8.7-pg16@sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a` (`PostgreSQL`).

All GPL, AGPL, and SSPL components are strictly refused across every wheel and image SBOM by `scripts/verify_n8_publication_pack.py`.
