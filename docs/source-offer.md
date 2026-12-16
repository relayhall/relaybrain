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
- `deployment/digester/sbom.digest.json` (mirrored at `deployment/sbom/sbom.digest.json`) — `relaybrain-digest` container image (`Dockerfile.digest`) + `tesseract-ocr`, `tesseract-ocr-eng` and `tesseract-ocr-pol` (`Apache-2.0`).
- `deployment/sbom/sbom.pgvector.json` — digest-pinned `pgvector/pgvector:0.8.7-pg16@sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a` (`PostgreSQL`).

- `deployment/sbom/sbom.gateway.json` — the gateway image `nginx:1.27-alpine@sha256:4ff102c5d78d254a6f0da062b3cf39eaf07f01eec0927fd21e219d0af8bc0591` (nginx 1.27.4 on Alpine Linux 3.21.3, `BSD-2-Clause`; installer constant `GATEWAY_IMAGE`, bundle file `images/gateway.tar`).
- `deployment/sbom/sbom.codemap-qdrant.json` — the CodeMap Qdrant image `qdrant/qdrant:v1.18.3@sha256:0bd98fa7977f1e75694779359ca4e212822e5a71334e28421182f72f209d5286` (Qdrant v1.18.3 on Debian GNU/Linux 13, `Apache-2.0`; installer constant `CODEMAP_QDRANT_IMAGE`).
- `deployment/sbom/packages.<image>.json` — the FULL installed-package list of every shipped image, base layer included (section 6).

GPL, AGPL, and SSPL components are refused in every wheel and image SBOM listed above by `scripts/verify_n8_publication_pack.py`, with exactly one named exception: the Debian package `ffmpeg` `7:5.1.9-0+deb12u1` (`GPL-2.0-or-later`) in the `relaybrain-digest` image. It is admitted only as a separate child process (`execve`) inside the network-isolated digester container, never linked into Python or RelayBrain code (ratified separate-process CLI exception, attachments design section 15 row 7). The verifier admits that one package, at that one version, in that one SBOM, and only with the `os-runtime-subprocess` purpose and the exception basis recorded on the component; any other GPL, AGPL or SSPL component, or `ffmpeg` at another version or in another SBOM, is refused. Its source offer is section 5. The full package lists of section 6 are a different thing: they inventory the unmodified distribution packages of the base layers and are not subject to that refusal.

## 5. GPL-2.0-or-later Written Source Offer: `ffmpeg` (`relaybrain-digest` Container Image)

The `relaybrain-digest` image contains the Debian 12 (bookworm) package `ffmpeg` `7:5.1.9-0+deb12u1` (`GPL-2.0-or-later`), installed unmodified from the Debian security archive by `Dockerfile.digest`, together with the libraries of the same source package that it depends on (`libavcodec59`, `libavdevice59`, `libavfilter8`, `libavformat59`, `libavutil57`, `libswresample4`, `libswscale6`, all `7:5.1.9-0+deb12u1`). It runs only as a separate child process (`execve`) of the digester, never linked into RelayBrain or Python code.

The corresponding source is the Debian source package `ffmpeg` `7:5.1.9-0+deb12u1`. Obtain it with `apt-get source ffmpeg=7:5.1.9-0+deb12u1` on Debian 12 with the security `deb-src` line enabled, or download the three files directly from `https://security.debian.org/debian-security/pool/updates/main/f/ffmpeg/`:

| Source file | SHA-256 |
|---|---|
| `ffmpeg_5.1.9.orig.tar.xz` | `d9b593bb2ba93d4b50f74177e0cdcd41747e708596367deed0c30348a71dd176` |
| `ffmpeg_5.1.9-0+deb12u1.debian.tar.xz` | `71b20472ecd2764bc98e3229d34c0f7c8dcfe4a6cbacc23fd5604c23bac04632` |
| `ffmpeg_5.1.9-0+deb12u1.dsc` | `055f82fca9a92f1d47216be2c2488d09373c7ca154806fbc36b0127c191d5104` |

The same offer is machine-readable in `deployment/sbom/source-offer.json` (`gpl_2_0_or_later_separate_process`). The GNU GPL 2 text is at `/usr/share/common-licenses/GPL-2` and the package copyright file at `/usr/share/doc/ffmpeg/copyright` inside the image. This offer is valid for three years from the day the image is handed over, and covers anyone who received the image, whether pulled or loaded from an air-gap bundle.

## 6. Base Layers of Shipped Images

The air-gapped install loads whole images (`docker save` output: `images/{relaybrain-api,relaybrain-lifecycle,relaybrain-ingest,relaybrain-digest,pgvector,gateway,llamacpp}.tar`), so the base layer of every image is redistributed with it. Each image is covered in two parts:

1. The curated SBOM (`sbom.*.json`, section 4) lists the closure the product adds or depends on, with reviewed licences, and is gated against copyleft.
2. The FULL list of packages the image holds, base layer included, is `deployment/sbom/packages.<image>.json` (CycloneDX 1.6), generated from the image's own package database (`/var/lib/dpkg/status` or `/lib/apk/db/installed`) by `scripts/image_package_inventory.py` with the Docker CLI and the standard library only (nothing is added to the lock). `deployment/sbom/images-manifest.json` names each file under `package_inventory`, and `scripts/verify_n8_publication_pack.py` fails when an image has none, when its recorded base or pinned reference differs from the manifest, or when it lists no packages.

| Image | Base or pinned reference | Operating system | Packages | Full list |
|---|---|---|---|---|
| `relaybrain` (api, lifecycle, ingest) | `python:3.11-slim@sha256:e031123e3d85762b141ad1cbc56452ba69c6e722ebf2f042cc0dc86c47c0d8b3` | Debian 13 | 87 | `deployment/sbom/packages.relaybrain.json` |
| `relaybrain-digest` | `python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df` | Debian 12 | 314 | `deployment/sbom/packages.relaybrain-digest.json` |
| `pgvector` | `pgvector/pgvector:0.8.7-pg16@sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a` | Debian 12 | 144 | `deployment/sbom/packages.pgvector.json` |
| `gateway` | `nginx:1.27-alpine@sha256:4ff102c5d78d254a6f0da062b3cf39eaf07f01eec0927fd21e219d0af8bc0591` | Alpine Linux 3.21.3 | 67 | `deployment/sbom/packages.gateway.json` |
| `llamacpp` | `ghcr.io/ggml-org/llama.cpp:server@sha256:472fde764c6c0d48d76f6563aeef68fedb7bb3514b2e2b5b71997cae26412ccb` | Ubuntu 26.04 | 376 | `deployment/sbom/packages.llamacpp.json` |
| `codemap-qdrant` | `qdrant/qdrant:v1.18.3@sha256:0bd98fa7977f1e75694779359ca4e212822e5a71334e28421182f72f209d5286` | Debian 13 | 81 | `deployment/sbom/packages.codemap-qdrant.json` |

The base layers contain unmodified distribution packages under copyleft licences that the curated SBOMs do not list (for example the shell, GNU core utilities and `apt` on Debian and Ubuntu, and `busybox` (`GPL-2.0-only`) on Alpine). For these:

- the licence text of each Debian or Ubuntu package is `/usr/share/doc/<package>/copyright` inside the image, and the full GPL and LGPL texts are under `/usr/share/common-licenses/`; for Alpine the package database records the licence of each package;
- the base image is pinned by digest in the table, so the exact bytes are identifiable, and every package is listed with its version and its source package;
- the corresponding source of a Debian package is the Debian source package of that name and version (`apt-get source <source-package>=<version>`, or `https://snapshot.debian.org/`); for Ubuntu the same from the Ubuntu archive; for Alpine the `aports` recipe and distfiles of the listed origin and version at `https://gitlab.alpinelinux.org/alpine/aports`;
- for three years from the day an image is handed over, the source of any GPL or LGPL package in these lists is also offered on written request to the publisher of the release, to anyone who received the image.
