# relaybrain-digest: lock, licences, SBOM, weights and measurements (document door 7.1, 7.2)

## 1. Own lock and policy

`Dockerfile.digest` builds from `python:3.12-slim-bookworm` pinned by digest, installs `requirements-digest.txt`
with `--require-hashes`, then the RelayBrain wheel with `--no-deps` (the digester modules import only the standard
library and this lock; `tests/test_digester.py` `ImportIsolation` proves it). The build then runs, inside the image,
the same scripts CI runs for the core: `check_venv_lock.py requirements-digest.txt` (installed set equals the lock),
`audit_licenses.py --policy dependency-policy.digest.json` (written to `/app/licence-audit.digest.json`) and
`build_sbom.py --policy dependency-policy.digest.json --dpkg-status /var/lib/dpkg/status` (written to
`/app/sbom.digest.cdx.json`). Any mismatch fails the build.

The lock is the weight-free path and nothing else: et-xmlfile 2.0.0 (MIT), lxml 6.1.3 (BSD-3-Clause), openpyxl
3.1.5 (MIT), packaging 26.3 (Apache-2.0 OR BSD-2-Clause), pillow 13.0.0 (MIT-CMU exception), pypdfium2 5.14.0 (BSD-3-Clause/Apache-2.0 exception),
python-docx 1.2.0 (MIT), python-pptx 1.0.2 (MIT), typing-extensions 4.16.0 (PSF-2.0), xlsxwriter 3.3.5
(BSD-2-Clause), and the build tools pip 25.1.1, setuptools 80.9.0, wheel 0.48.0. Every requirement of
these is in the lock (`pip check` in the image reports only the RelayBrain wheel's own server dependencies, which are
deliberately not installed). The core's `dependency-policy.json` and `requirements-ci.txt` are unchanged, and the
digest policy's `allowed_licenses` equals the core's (`tests/test_digester.py` checks both).

### Licence exceptions in `dependency-policy.digest.json` (owner ruling: design section 19, ruling 10)

| Distribution | Version | Declared licence | Evidence (licence file, sha256 checked by the audit at build) | Basis |
|---|---|---|---|---|
| pillow | 13.0.0 | `MIT-CMU` | `pillow-13.0.0.dist-info/licenses/LICENSE` | permissive HPND/MIT-CMU text; unmodified, pinned with hashes |
| pypdfium2 | 5.14.0 | `BSD-3-Clause, Apache-2.0, dependency licenses` | `LICENSES/Apache-2.0.txt`, `LICENSES/BSD-3-Clause.txt`, `BUILD_LICENSES/pdfium.txt` | BSD-3-Clause and Apache-2.0 wrapper with the PDFium build's own licence file; unmodified, pinned with hashes |

The first draft also locked certifi (MPL-2.0), defusedxml (PSFL) and tqdm (MPL-2.0 AND MIT). Nothing in the image
requires them (they belong to the Docling closure, which is not in this image), so they and their exceptions are
removed; no MPL-2.0 component remains, so NOTICE carries no MPL source offer for the digester.

GPL, AGPL and SSPL components stay refused in RelayBrain and `relaybrain-digest`: no PyMuPDF/MuPDF, poppler, Ghostscript or linked ClamAV. Under owner ruling E1261 (Attachments & digestion §7, §15), ClamAV (GPL-2.0) is permitted strictly as an optional separate external process (`deployment/clamav/`) communicating over a local Unix socket (`zFILDES` FD passing) and never linked into RelayBrain.

## 2. SBOM

`/app/sbom.digest.cdx.json` (CycloneDX 1.6) lists the audited wheels, the native libraries bundled inside them, read
from each wheel's RECORD with sha256 (pillow.libs/, lxml.libs/, pypdfium2_raw/libpdfium), and every Debian package
dpkg reports installed, by name, version and architecture (`pkg:deb/debian/...`). No licence is asserted for bundled
libraries or Debian packages; their review belongs to N8 before the RC. Tesseract 5.3.0-2, tesseract-ocr-eng
1:4.1.0-2 and tesseract-ocr-pol 1:4.1.0-2 (bookworm) are pinned by version in `Dockerfile.digest`; the Debian
archive itself is not snapshotted, so a future rebuild fails loudly when Debian drops those versions.

## 3. Docling layout weights: licence and digest record

Docling and its weights are NOT in this image (section 7.1: the weight-free path runs without them; the Docling seam
in `parsers.py` returns `parser-unavailable` without the package and is never chosen without weights). If an operator
adds them, the installer must ask first and show size, source, digest and licence (design 7.2). The record, read from
the Hugging Face model API and model cards on 10 Nov 2026:

| Weights | Repository and revision | File, size, sha256 | Licence (model card) |
|---|---|---|---|
| Layout "heron" | `docling-project/docling-layout-heron` at `8f39ad3c0b4c58e9c2d2c84a38465abf757272d8` | `model.safetensors`, 171 658 996 bytes, `00333a43451945aaf89db8ca9c0a17e75d1537c17db60fdb91aa95f4c7929e0c` | `apache-2.0` |
| TableFormer accurate | `docling-project/docling-models` tag `v2.3.0` = `fc0f2d45e2218ea24bce5045f58a389aed16dc23` | `model_artifacts/tableformer/accurate/tableformer_accurate.safetensors`, 212 758 388 bytes, `2a7d6c924b3cd12fb99a09280ca9c33a89c5d60b93253617d2e088c1a40374d9` | `cdla-permissive-2.0` |
| TableFormer fast | same revision | `model_artifacts/tableformer/fast/tableformer_fast.safetensors`, 145 453 276 bytes, `3119563aab5a7c96fda4d621119b63fd8806272b86c30936d15507616422f718` | `cdla-permissive-2.0` |

The first draft recorded TableFormer as Apache-2.0 on an unpinned main branch: the model card of the `v2.3.0` revision says
`license: cdla-permissive-2.0` (the repository's tag list carries both `cdla-permissive-2.0` and `apache-2.0`).
CDLA-Permissive-2.0 is a permissive data licence outside RelayBrain's allowlist; whether weights under it may be
offered by the installer is an owner question (design section 19, ruling 10). The Python packages that would run the
weights (docling 2.149.0 and docling-ibm-models 4.0.4 on PyPI on that day, both MIT) and their torch-based closure are
not locked or audited here.

## 4. Measurements: weight-free path

`scripts/measure_digest_paths.py`, run inside the image with no network, a read-only root and the service uid. The Docling
path is not measured: it is not in the image (section 3), so the default is the weight-free path.

| Fixture (synthetic, generated by the script) | Bytes | Probe wall / CPU s | Digest wall / CPU s | Digest result | Peak RSS worker / Tesseract MiB |
|---|---|---|---|---|---|
| pdf-2p | 7121 | 0.078 / 0.078 | 0.076 / 0.076 | Derived `pypdfium2@5.14.0`, 5258 chars | 61.9 / 0.0 |
| pdf-50p | 172214 | 0.09 / 0.09 | 0.111 / 0.111 | Derived `pypdfium2@5.14.0`, 133138 chars | 61.9 / 0.0 |
| pdf-scanned-1p | 165122 | 0.078 / 0.078 | 0.566 / 1.26 | Derived `pypdfium2@5.14.0+tesseract`, 750 chars | 61.9 / 55.3 |
| docx-200par-table | 37662 | 0.124 / 0.124 | 0.126 / 0.125 | Derived `python-docx@1.2.0`, 13249 chars | 61.9 / 0.0 |
| png-ocr | 10677 | 0.056 / 0.056 | 0.144 / 0.167 | Derived `pillow@12.3.0+tesseract`, 23 chars | 61.9 / 36.7 |
| gif-2frames | 11737 | 0.058 / 0.058 | 0.164 / 0.183 | Derived `pillow@12.3.0+tesseract`, 23 chars | 61.9 / 36.8 |

Measured on the lane host on 10 Nov 2026 inside `relaybrain-digest` built from this tree (image 424 632 488 bytes as
Docker reports it), Python 3.12.16, fastest of 3 runs per cell, each run a fresh Python process
as a worker is (so the times include interpreter start and imports, about 0.05 s). Digest CPU includes the Tesseract
child. Every cell is far inside the probe's 30 s and 512 MiB and the digest's 1800 s and 1.5 GiB. The fixtures are
small and synthetic; a few-hundred-page scanned PDF scales with its OCR pages (about 0.5 s and 1.3 s CPU per scanned
page here), which was not measured.

## 5. Audio and video decoding (`ffmpeg` separate-process CLI exception, ATT-B6)

`Dockerfile.digest` pins Debian 12 (bookworm) `ffmpeg=${FFMPEG_VERSION}` (`7:5.1.9-0+deb12u1`). Inspecting the
package's `/usr/share/doc/ffmpeg/copyright` on 2 Dec 2026 confirms the default Debian build enables GPL components and
the resulting binaries (`ffmpeg`, `ffprobe`) are licensed under **`GPL-2.0-or-later`**.

Per the ratified design (`ATTACHMENTS-DIGESTION-DESIGN-RATIFIED-2026-12-01` §15 row 7, §6.3), `ffmpeg` and `ffprobe`
run **only as isolated child processes** (`execve`, `-threads 1`, networkless, capability-free uid slot) over a single
read-only file descriptor (`/dev/fd/<fd>`) returning metadata or 16 kHz mono s16le PCM to stdout. Neither Python nor
any RelayBrain module links against `libav*`/`ffmpeg`. `deployment/digester/sbom.digest.json` records `ffmpeg`
(`GPL-2.0-or-later`) with `relaybrain:dependency-purpose = os-runtime-subprocess` and
`relaybrain:copyleft-exception = separate-process-cli:ratified-2026-12-01-section-15-row-7`.

Streaming check (WSL2 Linux, 256 MiB synthetic MP4, `ffmpeg -threads 1 -ss 0 -t 5 -i /dev/fd/{fd}`): 0.092 s wall,
56 264 KiB max RSS, 0 tmpfs writes; `ffprobe` + `ffmpeg` also verified at exit code 0 under `RLIMIT_AS=512 MiB`.
