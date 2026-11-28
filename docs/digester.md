# relaybrain-digest: the document digester (document door DD-3)

The digester parses uploaded documents (PDF, DOCX, PNG/JPEG/WebP/GIF, Markdown, plain text) for the document door:
a bounded **probe** before commit and a full **digest** after commit (design sections 5, 7). It assumes a worker can be
fully compromised by its own input and makes sure such a worker sees nothing but that one input and outlives nothing
(design 7.3).

## Pieces

| Module | Runs as | Does |
|---|---|---|
| `relaybrain.digester` (`relaybrain-digest`) | supervisor: root in the container with only `CAP_SETUID` and `CAP_SETGID`; its own user in the host unit | Unix socket (directory 0711, socket 0666), `SO_PEERCRED` refusal of worker peers, one `SCM_RIGHTS` descriptor per request, slot pools (2 probe + 1 digest, queue of 4), worker start, answer bound, slot end, retirement |
| `relaybrain.digest_worker` / `digest_work` | a FRESH process per request, under the slot's uid | first refuses if it holds any capability; enters its tmpfs, sets `RLIMIT_AS` (512 MiB probe, 1.5 GiB digest), `RLIMIT_FSIZE` 256 MiB, `RLIMIT_NPROC` 32, `RLIMIT_NOFILE` 64, no core, `PR_SET_NO_NEW_PRIVS`, then probes or digests the one descriptor and writes one bounded answer |
| `relaybrain.digest_reaper` | the slot's uid, after every request | `kill(-1, SIGKILL)` (every process of that uid), census from `/proc/<pid>/status`, empties the slot tmpfs, removes System V and POSIX IPC objects of that uid |
| `relaybrain.parsers` | inside the worker | magic bytes, structure and active-content limits, pypdfium2 / python-docx / Tesseract, the Docling seam, the secret pre-scan |
| `relaybrain.digest_prescan` | inside the worker | the governor's pre-scan block, byte for byte (`tests/test_digest_prescan_copy.py`) |
| `DigesterClient` | relaybrain-api, the ingest worker | checks `SO_PEERCRED` = supervisor uid BEFORE passing the descriptor; passes only a regular file opened `O_RDONLY`; accepts only declared fields of a bounded, UTF-8, NUL-free answer bound to its request id; cuts the sample to 2 KiB |

## One request

1. The caller opens the staged file or CAS object `O_RDONLY` and connects; it checks the peer uid, then sends one JSON
   line and the descriptor.
2. The supervisor refuses a peer whose uid is a slot uid (a worker cannot submit requests), receives exactly one
   descriptor (more is refused and every received descriptor closed), checks it is a regular file opened read-only,
   and takes a slot (or answers `busy`).
3. It execs `python -I -m relaybrain.digest_worker` under the slot's uid and gid, no supplementary groups, a new
   session, a minimal environment, `TMPDIR` = the slot's tmpfs, with the descriptor as the only extra descriptor. With
   a delegated cgroup (host unit) the worker is placed in its own cgroup before it receives its request line.
4. It reads the answer until the worker exits (a background child that keeps stdout open cannot stall it), the cap
   (16 KiB probe, 2 x 16 MiB + 64 KiB digest wire) or the deadline (30 s probe, 1800 s digest).
5. It ends the slot: `cgroup.kill` when configured, then the reaper under the slot uid; it reaps the worker and
   checks `/proc` for any live process or IPC object of the slot uid. Anything it cannot confirm RETIRES the slot until
   the supervisor restarts (`status` lists retired slots).
6. It stamps `protocol_version` and the caller's `request_id` on the answer (the worker never sees the request id).

## Why the supervisor cannot do it alone

Without `CAP_KILL`, `CAP_DAC_OVERRIDE` or `CAP_FOWNER`, root in the container cannot signal a slot uid's process, read
its tmpfs or delete its files. That is deliberate: the reaper does those AS the slot uid, where the kernel allows
exactly that uid's processes and files.

A worker holds NO capability in any set (effective, permitted, inheritable, ambient) in BOTH shapes, and runs with
no-new-privileges, so nothing it starts can leave the slot uid, and `kill(-1)` from that uid reaches all of it: a
double fork, a new session, a process that ignores SIGTERM or set itself non-dumpable. How each shape gets there:

- **Container** (`user: "0:0"`, `cap_add: [SETUID, SETGID]`): the change from root to the slot uid clears the
  permitted, effective and ambient sets; the inheritable set is empty.
- **Host unit** (`User=relaybrain-digest`, `AmbientCapabilities=CAP_SETUID CAP_SETGID`): the supervisor is not root,
  so its uid change clears nothing, and an ambient capability survives the exec of a non-root program. Left alone,
  every worker would hold `CAP_SETUID` and could become a sibling slot's uid or the supervisor's. The supervisor
  therefore clears its ambient and inheritable sets (`PR_CAP_AMBIENT_CLEAR_ALL`, `capset`) before it starts any
  thread and again on the spawning thread right before every worker and reaper (capabilities are per thread; a fork
  copies the forking thread's sets), and confirms both are empty or starts nothing. The child then execs with empty
  ambient and inheritable sets and no file capabilities, so the kernel gives it empty permitted and effective sets.
  The clearing runs on the parent's thread, not in the child between fork and exec, because the supervisor is
  threaded and `subprocess`'s `preexec_fn` is not safe in a threaded process.
- **The bounding set** keeps `CAP_SETUID CAP_SETGID` in both shapes: lowering it needs `CAP_SETPCAP`, which neither
  shape grants. It grants nothing by itself; with the other four sets empty and no-new-privileges set, no exec can
  raise them.
- **The worker's own check**: its FIRST act, before it reads its request or touches the descriptor, is to read its
  four sets from `/proc/self/status`; any set that is not zero (or cannot be read) makes it answer
  `worker_holds_capabilities` and exit 4.

## Escape drill (design 7.3)

`tests/test_digest_escape_drill_live.py` runs the shipped compose overlay with only its image swapped for a drill
image (`scripts/digest_drill_image.py`: the shipped image plus the test build of the worker,
`tests/support/digest_drill_hostile.py`). A seeder and a caller run in their own containers with the store volume
(service uid, directories 0700, files 0400). Fixture exploits run in real workers and report; the caller records
(`tests/support/digest_drill_caller.py`). It proves, for real on the lane host's rootless Docker:

- the worker runs as its slot uid, no supplementary groups, no capabilities, `NoNewPrivs 1`, seccomp filter mode,
  with the designed limits and only its own descriptor;
- **the host-unit capability state** (`DigestHostShapeCapabilitiesLive`, harness
  `tests/support/digest_drill_host_shape.py`): a NON-ROOT supervisor (uid 900) that holds `CAP_SETUID` and
  `CAP_SETGID` as ambient, permitted and effective capabilities, set up as the service manager does and then exec'd,
  runs the real supervisor; its worker holds no capability in any set and cannot become a sibling slot's uid, the
  supervisor's or root, nor add a group (`EPERM`); a worker started straight from that inherited state (no clearing)
  refuses with `worker_holds_capabilities` and exit 4 before running its request;
- CAS, staging, credential and configuration paths do not exist for it (`ENOENT`, not `EACCES`);
- it has no network interface but `lo`; the document descriptor cannot be written, re-opened (read or write) through
  `/proc/self/fd` or re-moded;
- the only directory it can create files in is its own slot tmpfs (and the IPC namespace's `/dev/mqueue`, whose
  entries the reaper removes); `/dev/shm` does not exist;
- files, directories made unreadable, links, FIFOs and System V / POSIX IPC objects it leaves are gone for the next
  request in that slot;
- **the leftover-process fixture**: a double-forked child in a new session that ignores SIGTERM, SIGHUP and SIGINT,
  is non-dumpable and holds the descriptor and stdout is dead, the slot NOT retired, when the next request in the same
  slot starts, and the request that left it did not stall. It does not prove that the census reads
  `/proc/<pid>/status` rather than the owner of `/proc/<pid>`: on the lane host's kernel a non-dumpable process's
  `/proc/<pid>` stays owned by its uid (measured; the fixture records `proc_dir_owner`), so a census by directory
  owner would find it as well. `tests/test_digester.py` (Reaper) pins the status-based census in the source;
- a concurrent worker in another slot cannot list or open the first worker's `/proc/<pid>/fd`, `mem`, `environ`,
  `cwd`, `root` or tmpfs, and never reads its document;
- it cannot unlink, rename, re-mode or bind beside the supervisor's socket, and the caller still finds the
  supervisor's uid there; it cannot submit requests to the supervisor;
- `RLIMIT_AS` stops a 900 MiB allocation; `RLIMIT_NPROC` stops a fork bomb; a worker past its deadline is killed and
  answers `inspection_failed`, leaving nothing;
- the real parsers answer through the sandbox (PDF text layer, DOCX with a table, PNG through Tesseract, the
  whole-text secret scan), and the parser suite runs in the image with every library and no skip.

`scripts/digest_escape_mutation_proof.py` runs the control and fifteen mutants, each red on its named test while the
drill still ran: the CAS mounted read-only (M1), two slots under one uid (M2), the kill skipped (M3), the kill and the
confirmation skipped (M4), no tmpfs wipe (M5), no IPC clean-up (M6), a writable socket directory (M7), a network
(M8), no `RLIMIT_AS` (M9), worker peers served (M10), a shared IPC namespace (M11), waiting for EOF after the worker
exited (M12), no `RLIMIT_NPROC` (M13), the supervisor clearing neither its ambient nor its inheritable set (M14), the
worker not checking its own capability sets (M15). Removing only the ambient clear is an equivalent mutant (lowering
the inheritable set lowers the ambient set with it), so M14 removes the whole drop.

### What the lane host's container shape cannot give, and what stands in

- **A per-request cgroup and `cgroup.kill`**: an unprivileged (rootless) container sees `/sys/fs/cgroup` read-only, so
  the container shape has no delegated cgroup. The per-request kill there is the slot reaper's `kill(-1)` as the slot
  uid plus the `/proc` census, drilled above; the container's `pids_limit` and `mem_limit` bound the whole digester.
  The cgroup code path (`CgroupSlots`: own cgroup, per-request child, placement before the go line, `cgroup.kill`,
  `populated 0`, removal) is proven separately on a real delegated cgroup v2 scope by
  `tests/test_digest_cgroup_live.py` (run under `systemd-run --user --scope -p Delegate=yes`), without uid switching;
  removing the `cgroup.kill` write turns it red.
- **A PID namespace per worker**: needs `CAP_SYS_ADMIN`; not used. Other slots' processes are visible by pid, but
  their `fd`, `mem`, `environ`, `cwd` and `root` are not readable (different uid, no capabilities), as drilled.
- **The host-unit shape** (`deployment/digest/relaybrain-digest.service`) is not run under systemd: the lane host has
  no root and no system manager for it. Its capability state (non-root user, ambient `CAP_SETUID CAP_SETGID`,
  no-new-privileges) is drilled as above; its `ProtectProc`, `PrivateIPC`, `Delegate` and directory settings are
  not. Under `ProtectProc=invisible` the supervisor cannot see worker processes, so in that shape
  the reaper's census and the cgroup's `populated 0` are the confirmation. The host unit's slot directories share one
  768 MiB tmpfs; the per-slot 256 MiB bound is per file (`RLIMIT_FSIZE`) there, not per slot.

## Deployment settings both shapes carry

- `RB_DIGEST_FORBIDDEN_UIDS`: the core's PUID and the owner of the CAS files and credentials. The supervisor refuses
  to start when a slot uid, or its own uid, is one of them. The compose overlay requires `RELAYBRAIN_PUID` and
  `RELAYBRAIN_CAS_OWNER_UID` from the deployment's environment; the host unit carries the same two as installer
  placeholders (an unreplaced placeholder is not a number, and the supervisor does not start).
- Task limit (`pids_limit` / `TasksMax`) 128: three slot uids at `RLIMIT_NPROC` 32 each, the supervisor's threads
  (main, accept, one per active or queued connection), one reaper per slot and init come to 113 at most
  (`tests/test_digester.py`, `tasks_needed`).

## Wire

Request (caller to supervisor, one line, with one descriptor): `{"protocol_version": 1, "request_id": <32 hex>, "op":
"probe"|"digest"|"status", "media_type": ..., "original_filename"?: ..., "ocr"?: bool}`. Probe answer fields:
`status, code, media_type, byte_length, sha256, pages, dimensions, word_count, sample, digestion, scan,
secret_findings, detail`; digest answer fields: `status, code, text, pages, word_count, enriched_by, truncated, reason,
detail`; both plus `protocol_version` and `request_id`. `status` (no descriptor) answers `retired` and `slots`.
