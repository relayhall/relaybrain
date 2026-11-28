# relaybrain-clockd: clock evidence for the Solo-Compose profile

The final-access fence compares the database primary's clock and the API process's clock with the signed lifecycle
expiry, so both need evidence-bounded absolute time error (docs/postgres-runtime.md, docs/clock-collector.md). In the
host-unit profile the API process collects that evidence itself: the clock helper, the discipline daemon through
`systemctl`, the Docker socket and the primary container's `/proc/<pid>/ns/time`. A container cannot see any of
those without host privileges. In the Solo-Compose profile (RelayBrain as containers next to a RelayHall
`docker compose` stack on one Linux host) one small host service, `relaybrain-clockd`, takes over that host-side half
and serves it to the API container over a read-only Unix socket. This document is the protocol, which is the explicit
translation/trust contract docs/clock-collector.md requires for moving observations between processes.

Supported runtime: one Linux host with systemd, rootful Docker Engine without `userns-remap`, and exactly one active
discipline daemon of `systemd-timesyncd.service`, `chrony.service` or `chronyd.service` (chrony only with `rtcsync`
in its active configuration). Rootless Docker, `userns-remap`, Docker Desktop, ntpd, hosts without systemd and
remote or managed primaries are not supported: under a user namespace the peer uid reads as the overflow uid and
the same-credential `/proc` read fails, and both refuse (fail closed).

## The service

- Entrypoint `relaybrain-clockd --config <file>` (src/relaybrain/clockd.py); unit template
  deployment/clockd/relaybrain-clockd.service; configuration example deployment/clockd/config.clockd.example.json
  (`socket_dir`, `helper`, `helper_sha256`, `compose.project`, `compose.service`, `compose.network`, optional
  `compose.projects`, the compose projects whose containers may run processes of clockd's uid).
- It runs as the core backend's PUID:PGID (the same uid and gid as the PostgreSQL container and every RelayBrain
  container) with the docker group as its only supplementary group, an empty capability bounding set and
  `NoNewPrivileges`, and no network (`PrivateNetwork`). That is the host-unit API's credential; the docker group
  moves from the API process to clockd, which has no network listener. It refuses to run as root.
- The account rule: clockd refuses to start (exit 3), and refuses every `resolve`, when its uid has a login shell or a
  password in passwd (or, where readable, an unlocked shadow entry), or when a process with that uid as its real,
  effective, saved or filesystem uid runs outside clockd's own process tree and outside a container of an allowed
  compose project (the container id from the process's cgroup, its compose project label from Docker). A host
  process of that uid could replace the socket and pass the SO_PEERCRED check.
- The socket is `<socket_dir>/clockd.sock`, mode 0600, in a directory that must be owned by clockd's uid with mode
  exactly 0755 (systemd's `RuntimeDirectory`). It is bind-mounted read-only into the API container only; the lifecycle
  singleton uses no clock evidence and does not get it. Container processes of the same uid cannot reach the
  directory (another mount namespace).
- A host loop collects one helper sample every 50 ms (HostCollector: the active daemon's `InvocationID` brackets the
  helper; a change of daemon or invocation resets the baseline). Nothing else is cached: every container inspection
  is a fresh Docker read (`GET /containers/<id>/json` on the local socket only) plus live reads of
  `/proc/<pid>/stat` (starttime) and `/proc/<pid>/ns/time`. At the 5 ms primary loop that is up to about 400 Docker
  reads per second; the rootful drill measures the rate under load (tests/test_clockd_rootful_live.py, scenario i).
- At most 16 connections are served at once; more are answered `busy` and closed. A begin/end exchange must finish
  within 1 s of accept on clockd's side; the API's own window is far shorter (below).

## The protocol (version 1)

One Unix stream connection carries exactly one exchange and is then closed. Messages are one JSON object per line
(LF), at most 16384 bytes, UTF-8, without duplicate keys, each with `"v": 1`. A refusal is
`{"v":1,"ok":false,"reason":<code>}` with exactly those keys and a code from: `bad_request`, `peer_refused`, `busy`,
`no_match`, `several_matches`, `outside_network`, `network_unresolved`, `docker_unavailable`, `account_refused`,
`own_domain` (clockd's own clock domain is not provably the host's), `peer_domain` (the connecting process's is not,
or it is not bound to the connection). Anything else is a protocol error. Both ends read the peer's uid with SO_PEERCRED: clockd answers only its own uid;
the API accepts only the pinned clockd uid.

### resolve (once per API process)

Request `{"v":1,"op":"resolve"}`. clockd runs the account rule, then asks Docker for the network labelled
`com.docker.compose.project=<project>` and `com.docker.compose.network=<network>` (exactly one, else
`network_unresolved`) and for the running containers labelled with that project and
`com.docker.compose.service=<service>`: none is `no_match`, two or more `several_matches`. The one match is inspected
again: its labels must still match, and it must be attached to exactly one network, the installer's (else
`outside_network`). The answer is `{"v":1,"ok":true,"op":"resolve","container":<64 hex>,"network":<64 hex>,
"address":<address>}`.

The API (foundation/postgres/clockd_client.py, `ClockdEvidence.collect`) pins that identity for its whole life,
after checking that the address equals its configured `database.hostaddr` (the static address of the internal
network). `several_matches`, `outside_network`, `account_refused` and a different address are verdicts (exit 3); a
socket that does not answer yet, `no_match`, `docker_unavailable`, `network_unresolved` and `busy` are "not yet",
re-tried within `ready_wait` and then exit 5. The receipt's postmaster start is pinned by the entrypoint as before.
A re-created or restarted primary fails these pins: the process exits 4 and the restarted process resolves the new
identity. That is the Solo-Compose amendment of docs/clock-collector.md's "never automatic trust renewal": the new
identity comes from installer-written compose labels, through the root-equivalent clockd, never from a hand edit.
Compose labels are root-equivalent input (any holder of the Docker socket can label a container): they are trusted
like clockd itself, and two matches or a match outside the installer's network are refused.

### A primary sample: begin, the SQL receipt, end

1. The API reads its own monotonic clock (`sent`), then sends `{"v":1,"op":"begin","container":<pinned id>}`.
2. clockd first proves its own clock domain and the connecting process's (below; refusals `own_domain`,
   `peer_domain`), then answers `{"v":1,"ok":true,"op":"begin","boot_id":..,"domain":"host","peer_domain":"host",
   "host":..,"inspection":..}`: its boot id read now, its own and the peer's domain results, the host part (`{"daemon","invocation",
   "previous","sample"}`: the newest helper sample, the one before it of the same daemon invocation or null, or the
   string `host_unavailable`), and a fresh inspection of the named container, which must carry the installer's
   project and service labels (clockd is no Docker read oracle for any other id) (`{"captured_ns","id","networks","pid","starttime",
   "started_at","time_ns"}`, `captured_ns` read before the Docker request) or the string `inspection_failed`.
3. The API runs `primary_sql_receipt` on its own association connection.
4. It sends `{"v":1,"op":"end"}`; clockd proves both domains again and answers `{"v":1,"ok":true,"op":"end",
   "domain":"host","peer_domain":"host","inspection":..}`, a second fresh inspection.

The API accepts the pair only if all of these hold:

- (a) the server's SO_PEERCRED uid equals the pinned clockd uid;
- (b), as amended by A1: clockd's `boot_id` equals the API's own `/proc/sys/kernel/random/boot_id`, and each end
  proves its own clock domain is the host's: its `/proc/self/ns/time` link equals its `time_for_children` link and
  its `/proc/self/timens_offsets` parses, split on whitespace as the kernel prints it, to exactly two lines,
  `monotonic 0 0` then `boottime 0 0` (any other line, field, value or parse error refuses). clockd does this at
  start and on every `begin` and `end` (it refuses with `own_domain` otherwise), the API at process start, before
  `begin` and after `end` of every sample (and its namespace must still be the one it started in).
  Namespace inodes are not compared across the two ends: Docker Engine 29.5 and later give every container a private
  time namespace with zero offsets, whose clocks are the host's, and a time namespace offsets exactly
  CLOCK_MONOTONIC and CLOCK_BOOTTIME. The link equality matters because `timens_offsets` shows the for-children
  namespace, not the process's own. The translation between the two ends is the identity, valid only while this
  holds; any non-zero offset is refused, never translated (foundation/postgres/clock_domain.py);
- (b), clockd's second observer: clockd reads the same facts for the connecting process, the SO_PEERCRED pid, bound
  to the connection: its `/proc/<pid>/stat` starttime is no later than clockd's accept of the connection
  (CLOCK_BOOTTIME at accept in clock ticks, truncated as the kernel truncates starttime) and unchanged after the
  reads, and where the kernel provides `SO_PEERPIDFD` (Linux 6.5 and later), that pidfd must name the same pid and be
  alive after the reads. A mismatch, a later starttime, a missing pid or a read error refuses begin or end with
  `peer_domain`. The reads need the API process to be dumpable and to hold no capability clockd lacks
  (`relaybrain-api` runs with `cap_drop: [ALL]` as the core's uid);
- (c) `sent` <= begin's `captured_ns` <= the API's clock when begin arrived; end's `captured_ns` is not earlier than
  the end of the SQL receipt; both inspections name the pinned container, carry exactly one `[network, address]`
  pair equal to the pinned one, and are equal in every field but `captured_ns`;
- (d) the receipt's address, postmaster start and port (5432) match, as in `local_primary`;
- (e) everything completes before `min(host valid_until, receipt captured + 250 ms)` in the API's monotonic clock.

The host observation is recomputed by the API from the raw helper samples with the collector's own rules
(`observation()`: maximum error plus precision plus the syscall bracket, drift rounded up, the BOOTTIME and REALTIME
overlap with the sample before it; synchronized only with a consistent previous sample). A sample must lie in the
API's past. No grace is added: socket latency consumes the same 250 ms window. A refused, closed, late or malformed
answer fails the sample, which invalidates the monitor at once (`ClockSupervisor`, paired mode). A failure after a
valid host part carries that host (`clock_host`), so the watchdog counts the host as present and a primary that
stays unavailable (a re-created container) ends the process after the evidence deadline (exit 4).

## The API configuration

`clock` in the API's JSON configuration takes the Solo-Compose form instead of the helper and the hand-pinned
primary (docs/pg-deployment.md):

```json
"clock": {"clockd": {"socket": "/run/relaybrain-clockd/clockd.sock", "uid": <clockd uid>},
          "bounds": {"primary_uncertainty_ns": 0, "verifier_uncertainty_ns": 0, "rate_ppm": 0,
                     "margin_ns": 0, "guard_age_ns": 0}}
```

The two forms never mix; `uid` must be a non-root uid. Bounds stay the separately accepted measured budgets.

## Proofs

- Unit suites: tests/test_clockd_client.py (each of (a) to (e), the host part, framing, resolve), tests/test_clockd.py
  (resolve, the account rule, the server on a real socket, binding), tests/test_clock_daemons.py (the daemon set,
  chrony with rtcsync, the Docker path), tests/test_clockd_profile.py (configuration, the paired supervisor, the
  entrypoint's once-per-process identity).
- The rootful drill, tests/test_clockd_rootful_live.py (root on a disposable rootful Docker host, gated by
  RB_TEST_CLOCKD_ROOTFUL=1): the shipped unit at a non-login uid with no capabilities; a compose-labelled pgvector
  primary at that uid with `cap_drop: [ALL]`; the client in an API-shaped container; an impostor socket served by
  another uid; the clock-domain cases of A1 (a private zero-offset namespace accepted; an offset namespace, a
  for-children namespace that differs, the trap shape and an exec into an offset namespace refused by the API with
  the named reason; the same offset and trap shapes through a raw protocol client refused by clockd with
  `peer_domain`); a host process of the uid; two labelled containers; a labelled container outside the network; a
  restart and a re-create of the primary with the client in the primary's network namespace (their real-bridge
  variants belong to the N6 proof); the exchange for 60 s under CPU load. Each case records the process's own links
  and raw offsets.
- scripts/clockd_mutation_proof.py: each guard above is removed alone and its named tests must go red; `--live` adds
  the mutants whose proof is the rootful drill.

The container images and the entrypoint wrapper (its boot wait asks clockd for a synchronized host observation
before the API starts) are slice D1-b, docs/solo-compose-images.md. Not part of this slice: the timing harness that measures and accepts
the budgets, the installer and `relaybrain doctor`, and the core's pinned-certificate trust. A WSL2 test host proves
the protocol, SO_PEERCRED, identity and the container behaviour, not clock realism: its clock is driven by the
hypervisor.
