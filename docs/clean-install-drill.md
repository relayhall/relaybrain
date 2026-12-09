# Recorded clean-install drill (stand-alone design v0.2 section 9, slice S6)

The drill shows that someone who has only the shipped docs can install RelayBrain beside a RelayHall core on a
fresh host, reach Search by Meaning, and back up, restore and resume. `scripts/clean_install_drill.py` records the
drill; it does not automate the install.

## Host and operator

- A fresh, disposable Linux VM (Debian 12 or Ubuntu 24.04, at least 4 vCPU, 16 GiB, 40 GiB disk) with rootful
  Docker Engine and systemd-timesyncd. It is the owner's to create and to destroy.
- The operator is a fresh agent or person who has only this tree's `docs/installer.md` and the core's install doc.
  Any step that needs knowledge from anywhere else is a finding.
- Allow about 1.5 h for the clock and lifecycle soaks.

## The plan

`deployment/clean-install/drill-plan.json` lists the design's steps in order. Every RelayBrain command is quoted
verbatim from `docs/installer.md`; `check-plan` (and `tests/test_clean_install_drill.py`) fail when the doc and
the plan differ, so the drill cannot drift from the page. Each doc example value (estate, source tree, clock probe
and its sha256, return bundle, backup directory) is replaced only by a declared `--var`, and the receipt lists each
replacement. Steps in the core's dashboard, and the proofs that need a person (the meaning search with no shared
word, the screenshots), are manual: answer `done` or `finding: <what went wrong>`.

```
python3 scripts/clean_install_drill.py check-plan --plan deployment/clean-install/drill-plan.json --doc docs/installer.md
sudo python3 scripts/clean_install_drill.py run --plan deployment/clean-install/drill-plan.json \
  --doc docs/installer.md --receipt-dir /root/rb-clean-install-receipt \
  --var ESTATE=/var/lib/relaybrain --var SOURCE_DIR=/opt/src/relaybrain \
  --var CLOCK_PROBE=/opt/release/clock_probe-linux-amd64 --var CLOCK_PROBE_SHA256=<sha256> \
  --var RETURN_BUNDLE=/root/return-bundle.json --var BACKUP_DIR=/var/backups/relaybrain-drill
```

## The record

The run stops at the first failed command or the first finding. A doc gap is fixed in `docs/installer.md` in its own
change, and the drill runs again from the first step on a fresh host, so the record covers an unedited run. `--from
<step>` only continues a paused run in the same receipt directory, and only while the plan and the doc are unchanged.

The receipt directory holds `receipt.json` (plan and doc sha256, the RelayBrain commit, host facts, and per step the
command as run, exit status, start, duration and log sha256), `RECEIPT.md`, one log per command step, and
`SHA256SUMS`. `rh_` credentials, Bearer values, private keys and `password|secret|token = value` pairs are redacted in
every file. Add the screenshots of the core proof and the restore proof, the core's commit and the image digests the
receipt lists, then file the board Report (summary at most 500 characters) on the RelayBrain stand-alone card and the
release-candidate card. Accepting the record for the public release candidate is the owner's.
