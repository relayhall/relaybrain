# Knowledge Fabric store driver (RB-5)

`relaybrain.drivers.fabric.KnowledgeFabricDriver` serves Knowledge Fabric (KF) vault notes through the
native v2 `/knowledge/search` and `/knowledge/get` routes and the channel-protected MCP tools. Every
result and every byte window passes the same Guardian as CAS revisions. The driver reads the vault only
through the governed kf-broker, with one dedicated read-only broker credential held by the deployment.
RelayBrain never forwards a credential chosen by a caller.

RB-11 Governor v0 (docs/governor.md) adds a SECOND, separate Knowledge Fabric credential: the relay-class
write credential (`governor.credential_file`) the Governor uses to propose and commit notes. The driver's
read credential stays read-only and unchanged; the two are different files and different values, and the
Governor reads written notes back through this driver's hydrate path.

## Wire

| Leg | Broker call | Notes |
|---|---|---|
| search | `POST /v0/search` `{query, limit, owner:"any", mode:"hybrid"}` | Broker hybrid search (lexical plus kf-rag semantic). RelayBrain does not call kf-rag directly. |
| get / hydration | `GET /v0/note?path=<percent-encoded>` | Response `content` is unwrapped from `<kf-data …>`. The bytes are re-encoded UTF-8, and their sha256 must equal the broker's raw-file `sha256`; otherwise they are refused. |

Both calls send the `X-KF-Credential` header. The value is read from `credential_file` on each call and never logged. Redirects are not followed and environment proxies are ignored.

Refs are `kf:` followed by the percent-encoded vault path (`urllib.parse.quote(path, safe="/")`). They are printable ASCII and contain no `<`, `>` or backtick. Only the canonical spelling is accepted, so `%2F` and other alias refs are refused, as is path traversal.

## Compartments and categories

| Vault path | Compartment | Category | Who may read |
|---|---|---|---|
| `knowledge/users/<dir>/…` | the mapped RelayHall account's personal compartment, **owner_only** | `kf:private` | only that account: consent grants never extend to external private notes |
| `knowledge/shared/…` | base compartment `kf:shared` | `kf:shared` | every principal the Guardian admits |
| `knowledge/public/…` | base compartment `kf:public` | `kf:public` | every principal the Guardian admits |
| `knowledge/groups/<group-uuid>/…` | that RelayHall group compartment (`stable_id = <group-uuid>`) when active | `kf:group` | that group space's read grantees |
| `knowledge/projects/…` | base compartment `kf:projects`; with frontmatter `relayhall_project: <uuid>`, that RelayHall project compartment instead (narrows, never widens) | `kf:project` | every admitted principal, or that project's grantees |
| `knowledge/sources/…` | base compartment `kf:sources` | `kf:source` | every admitted principal |

The following are excluded everywhere, from both search and get:

- notes whose file stem starts with `moc-` or `hub-` (navigation notes);
- `users/` directories with no identity-map entry (they fail closed before any broker read);
- notes in absent or disabled compartments;
- notes whose `relayhall_project` names an unknown project.

Governor writes (docs/governor.md) land only where this mapping reads them back: a personal note, a project note
stamped `relayhall_project`, or (Amendment A1) a shared note in the root of `knowledge/shared/`, which maps to
`kf:shared`. A `moc-`/`hub-` stem is refused at propose (`reserved_name`), because this driver never
serves it: from the title's slug before any broker call (dd59ef60), and from the rendered path after it.

Every result has `contentKind` `docs`. Titles come from the frontmatter `title`, else the first `# ` heading, else the file stem. The snippet is the body after the frontmatter and the leading headings, whitespace-collapsed and capped at 380 characters. The Service fences both, as for CAS rows.

The categories must be declared in the deployment's `categories`; `build` refuses a `kf` driver otherwise. They must also be published in the RelayHall Service descriptor (`knowledgeSource.categories`), or core drops the rows.

## Identity map rule

The map is static deployment configuration and is never in Git:
`{"account": <RelayHall account UUID, lowercase>, "actor": <KF actor>, "path_prefix": "knowledge/users/<actor dir>/"}`.

- Accounts, actors and prefixes must each be unique.
- A private note is released only to the mapped account, and only from that account's own active personal compartment (`Scope.owned`).
- A private note is also *read* only for that account. `hydrate(ref, scope, deadline)` refuses a mapped `users/<dir>/` path before any broker call unless the mapped account's personal compartment is in `scope.owned`. Search candidates are narrowed by the same predicate (`_owns`), so no other account's get or search triggers a `/v0/note` read of a private note, even when that account holds a consent grant.
- The broker's own `owner` label for the note must equal the configured actor, so a swapped or mistyped prefix fails closed.
- Shared, projects and sources notes reach every bound principal the Guardian admits: active, current binding, fresh ACL and live lifecycle snapshot.

## Guardian contract change

This section requires independent review.

- **Base compartments.** `Control.ensure_base(deployment, stable_id, label, actor)` creates a compartment of kind `base` with no grants. It is never lifecycle-managed, so snapshot reconciliation cannot disable it. `Control.authority` adds every *active* base compartment to the scope of every admitted principal. `Control.deactivate` is the operator kill switch, and a disabled base compartment stays disabled across restarts.
- **Owner-only release.** `Control.authority` returns a `Scope`, which is a `frozenset` with `owned`: the caller's own active personal compartments that it can read. `security.admits(scope, row)` is the single release predicate for both store paths. It is `row[0] in scope`, and additionally `row[0] in scope.owned` when the row is `owner_only`. For CAS rows it is exactly the previous check.
- **External-store hydration.** When a driver declares `ref_prefix` and `hydrate(ref, scope, deadline)`, `Service._row` routes those refs to it with the caller's current `Scope`, so the store can refuse before it reads. The store maps the ref to one compartment and returns bytes plus sha256. The Service then:
  - applies `admits`, the kinds/categories filter, the document cap and a recomputed sha256;
  - rechecks scope before ranking and again before release;
  - enforces get's `compartment_id`, byte-window, `contentHash`/`continueFrom` and `ifNoneMatch` rules unchanged.

  The CAS path (`RELEASE_FILTER_SQL`/predicate) is untouched.
- **Truthful reasons.**
  - A store that raises `TimeoutError` (its own earlier deadline) now reports `deadline` rather than `store-unavailable`.
  - The FTS driver's sqlite progress handler aborts a statement that runs past the shared search deadline, and sqlite reports that abort as `OperationalError`. The handler records that it fired, and only then does the driver raise `TimeoutError`, so a fired interrupt reports `deadline`. Any other sqlite error (missing table, lock, corruption) still reports `store-unavailable`.
  - During search hydration, `StoreUnavailable` drops that candidate and reports `store-unavailable`, and a hydration `TimeoutError` reports `deadline`.
  - In get, either one becomes `Unavailable` (503), never content or a refusal.
- `source_explain` labels provenance by what was released. CAS-only results keep `provenance: cited-CAS-revision`. When external rows are released, `provenance` is `external-store` (only external rows) or `cited-CAS-revision+external-store` (both), and `external_provenance: store-read-sha256-verified` is added.

## Configuration (deployment config only)

```json
"categories": ["relaybrain:note", "kf:private", "kf:project", "kf:shared", "kf:source", "kf:public", "kf:group"],
"drivers": [{"type": "fts"}, {"type": "kf"}],
"kf": {
  "broker_url": "http://<broker-host>:<port>",
  "credential_file": "/run/relaybrain-kf/credential",
  "identity_map": [{"account": "<uuid>", "actor": "<kf actor>", "path_prefix": "knowledge/users/<actor dir>/"}],
  "deadline_seconds": 2.5,
  "search_timeout_seconds": 15,
  "result_ttl_seconds": 300,
  "mode": "hybrid",
  "broker_limit": 20,
  "max_note_bytes": 16777216,
  "max_pending": 8,
  "max_pending_per_scope": 2,
  "cache_entries": 256
}
```

`max_pending_per_scope` (default 2, at most `max_pending`) caps the pending broker searches submitted under one caller's exact scope, so one account's distinct cold queries cannot fill the global queue and make KF `store-unavailable` for everyone. DEV runs `deadline_seconds` 2.0, which leaves room inside the Service's 3 s for hydration.

Keys may also be given on the driver entry itself, where they override the `kf` object. Unknown keys are refused, as are out-of-range values, a URL carrying userinfo, a query or a path, and a relative credential path. Base compartments are created (or reused) at startup under the configured `issuer` as the deployment.

Keep the credential file outside the config directory and bind only that file read-only, for example `/var/lib/relaybrain/estate/secrets/kf-credential` at `/run/relaybrain-kf/credential:ro`. It must not also appear under `/run/relaybrain/`. The source container needs a route to the broker; keep the satellite network and add a non-internal egress network. Nothing is published.

### Old base areas released to one owner (slice M, `legacy_base_owner`)

Project access design v3, section 4 and Q17 A. Two optional `kf` keys; both absent = today's mapping, byte for byte.

```json
"kf": {
  "legacy_base_owner": "<owner account uuid>",
  "legacy_routes": [
    {"prefix": "knowledge/shared/hubs/", "to": "owner"},
    {"prefix": "knowledge/shared/canonical/", "to": "public"},
    {"prefix": "knowledge/shared/", "select": "maps", "to": "group:<group uuid>"},
    {"prefix": "knowledge/sources/clawboard/", "to": "project:<project uuid>"}
  ]
}
```

- With `legacy_base_owner` set, a note of `knowledge/shared/`, `knowledge/projects/` or `knowledge/sources/` that
  RelayBrain maps to its base compartment today (no `relayhall_project` tag that narrows it to a project) is mapped to
  that Account's personal compartment, `owner_only`: the Guardian releases it only from the owner's own scope, and a
  consent grant on that compartment never extends to it (as for `knowledge/users/<dir>/` notes). The note keeps its
  path and its category (`kf:shared`, `kf:project`, `kf:source`), so filters and links are unchanged. No file moves.
- Tagged notes keep their project exactly as before; the public and Group areas are untouched.
- `legacy_routes` (default `[]`) is the owner's configuration for the questions left open by E1003: an ordered list;
  the first route whose `prefix` the path starts with (and, with `"select": "maps"`, whose file is a `moc-`/`hub-`
  map) decides; no match goes to the owner. Targets: `owner`, `public`, `group:<uuid>`, `project:<uuid>`. A prefix
  must be one of the three old areas or a folder inside one (ending in `/`, at most 8 levels).
- Narrower routes come first. A route whose prefix lies inside an earlier route's prefix would never apply (or only to
  its non-map files), so it refuses to start, naming both routes. The one allowed overlap is the same prefix listed
  first with `"select": "maps"` and then without (maps to one target, everything else to another). In the example,
  `shared/hubs/` stays the owner's because it is listed before the broader `shared/` maps route.
- Fail closed: an invalid owner, an invalid route, a duplicate (prefix, select) pair, more than 64 routes or routes
  without an owner refuse to start. A missing or inactive owner, Group or Project compartment releases the notes
  mapped to it to nobody.
- Only the owner can be a full reader while the setting is on (a full reader must be admitted by every target, and
  the owner target is owner-only). Everyone else, a reader of every Project included, sees hub titles masked ("Topic
  hub"), gets no raw map (moc/hub) bodies and no project maps imported from the old task board, and gets search hits
  without `sourceScore` scores. This is the intended concealment; tell readers before the switch.
- The same mapping decides search candidates (an old area's prefix is sent to the broker only for a caller one of its
  targets admits; `knowledge/projects/` is then sent to project readers for their tagged notes), the vault notes door
  (list, graph, stats; with routes configured every index entry is decided on its own), attachments and the full
  reader test (a full reader must also be admitted by every target).
- The Governor: with the setting on, the shared area is retired. `{"kind":"shared"}`, the shared compartment id and a
  stored shared note are refused `target_not_writable`, and an old-area note is never revised. The public area is the
  explicit organisation-wide target.
- Undo: remove the keys and restart. Notes written meanwhile stay where they were written.
- Not covered: the native store's own shared base (`rb:shared`) and Knowledge Fabric's own reader keys. The dry run
  says whether `rb:shared` exists; it cannot count its notes (no read function exposes a per-compartment count to the
  read logins), so count it read-only on the host before the switch.

Dry run (read-only), inside the source container with the config the service runs with:

```sh
relaybrain-legacy-areas --config /run/relaybrain/config.json --owner <owner uuid> [--routes routes.json] [--json]
```

It reads the broker's link graph metadata (`GET /v0/stats/linkgraph`, the deployment's read credential: paths and
front-matter keys, never a body) and the authority store's compartment catalog and read grants (SQLite opened
read-only; on PostgreSQL the service's own read functions). It prints, per old area and second-level folder, items by
target and kind (notes, maps, documents), items their own tag keeps in a Project, hidden items, the readers of each
target after the switch, the exported Accounts that lose items, and per Project its readers' losses. Without
`--owner` it evaluates the configured setting. It never prints a title, a body or a path below the second folder level.

### Deployment step: narrow the egress network to the broker (dispatcher, host root)

The `kf-egress` bridge (DEV `192.0.2.0/28`) is non-internal, so without a rule the source container can reach any host the VM routes to. The broker is published by Docker as `198.51.100.10:8940`, DNAT to the `kf-broker` container. Forwarded traffic therefore reaches `DOCKER-USER` with the container address as its destination, so match the original destination with conntrack, as the existing `grafana-ingress-firewall` rules do.

Install as `/usr/local/sbin/relaybrain-dev-kf-egress` (root 0755) with a oneshot unit modelled on `grafana-ingress-firewall.service` (`After=docker.service`, `ExecStart=… start`, `ExecStop=… stop`):

```sh
#!/bin/sh
set -eu
SUBNET=192.0.2.0/28            # relaybrain-dev_kf-egress
BROKER=198.51.100.10; PORT=8940  # kf-broker as published on the host
TAG=rb-dev-kf-egress-broker-only
allow="-s $SUBNET -p tcp -m conntrack --ctorigdst $BROKER --ctorigdstport $PORT -m comment --comment $TAG -j RETURN"
deny="-s $SUBNET -m comment --comment $TAG -j REJECT --reject-with icmp-admin-prohibited"
host="-s $SUBNET -m comment --comment $TAG -j REJECT --reject-with icmp-admin-prohibited"
remove() { chain=$1; shift; while iptables -C "$chain" "$@" 2>/dev/null; do iptables -D "$chain" "$@"; done; }
case "${1:-start}" in
  start)
    iptables -nL DOCKER-USER >/dev/null
    remove DOCKER-USER $allow; remove DOCKER-USER $deny; remove INPUT $host
    iptables -I DOCKER-USER 1 $deny
    iptables -I DOCKER-USER 1 $allow
    iptables -I INPUT 1 $host ;;
  stop)
    remove DOCKER-USER $allow; remove DOCKER-USER $deny; remove INPUT $host ;;
  *) echo "usage: $0 [start|stop]" >&2; exit 2 ;;
esac
```

The two `DOCKER-USER` rules are the narrowing: the broker connection passes (`RETURN`), and every other forwarded packet from `kf-egress` is rejected. Replies from the broker do not match `-s $SUBNET` and pass as before. The `INPUT` rule is the host-local complement. Traffic to an address of the VM itself that is not Docker-published (sshd, any host-native listener, including the `192.0.2.1` gateway) never traverses `DOCKER-USER`, and `INPUT` policy is `ACCEPT` today. The broker's own traffic is DNAT-forwarded, so the `INPUT` rule does not affect it.

Verify (expected: the broker `open`; every other target `blocked`, `OSError` with "No route to host"; both rule counters non-zero):

```sh
sudo docker exec relaybrain-dev-source-1 python -c 'import socket
for host, port in (("198.51.100.10", 8940), ("198.51.100.10", 22), ("192.0.2.1", 22), ("198.51.100.1", 53), ("1.1.1.1", 443)):
    s = socket.socket(); s.settimeout(3)
    try: s.connect((host, port)); print(host, port, "open")
    except OSError as e: print(host, port, "blocked", type(e).__name__, e.strerror)
    finally: s.close()'
sudo iptables -L DOCKER-USER -v -n --line-numbers | grep rb-dev-kf-egress-broker-only
sudo iptables -L INPUT -v -n --line-numbers | grep rb-dev-kf-egress-broker-only
```

Then re-run the health read-back (`/healthz` and broker `/health` from inside the source container) to confirm the broker leg is intact. Roll back with `relaybrain-dev-kf-egress stop`. If `kf-egress` is recreated with another subnet, update `SUBNET` first: `docker network inspect relaybrain-dev_kf-egress --format '{{json .IPAM.Config}}'`.

## Latency (measured 2026-10-09, DEV VM)

Broker hybrid search took 3.5 to 4.1 s. Note reads took about 3 ms each. The driver's per-call deadline defaults to 2.5 s, inside the Service's 3 s and core's 3 s dial timeout, when the caller names no budget; see "The search budget" below for a caller that does. A search that misses it:

- reports retrieval `partial` with reason `deadline`, or returns 503 when KF is the only store;
- never fabricates a hit.

The broker call keeps running in the background, on two workers, which matches the broker's per-credential cap of two in-flight searches. Its path list is kept for `result_ttl_seconds` under a key that binds the query to the caller's exact current scope, so another account never observes it. A repeat of the same query by the same account within the TTL is answered from that real broker result. Notes are always re-read, hash-checked and Guardian-checked at hydration.

At most `max_pending` searches are pending in total, and at most `max_pending_per_scope` for one caller's exact scope (readable and owned compartment ids). A caller over its own cap gets `store-unavailable` for that query alone. A repeat of its own pending query still joins that query, and other accounts are still admitted.

## The search budget (card 3e0ae06e)

Before this card a first search for a new text always answered `partial` with reason `deadline` and no KF rows, on
DEV and production, even when the caller allowed 8 s: the Service bounded every search by a fixed 3 s
(`service.py`) and this driver waited for the broker only `deadline_seconds` (2.5 s; DEV 2.0) of it, while the
broker's cold hybrid search took about 5.5 to 6.4 s. The caller's budget never reached RelayBrain. The rule now
(`src/relaybrain/budget.py`):

- A search request may carry `budget_ms` (integer, 1 to 8000; selector-v2 `sourceSearchRequest`). RelayHall core
  sends its per-source dial budget less a 300 ms return margin. When present it is the whole search's deadline:
  the store queries and every hydration read are bounded by it.
- When absent, RelayBrain's own `DEFAULT_SEARCH_SECONDS` (3 s) governs, exactly as before.
- This driver waits for the broker until the search deadline less its hydration reserve, `3 s - deadline_seconds`
  (0.5 s at the default, 1.0 s on DEV). Without `budget_ms` that is the old `deadline_seconds`; with it, a cold
  broker answer that fits the caller's budget is hydrated and released on the first call.
- A search that runs out of time still answers `partial` with reason `deadline` (or 503 when KF is the only
  store), never an empty success, and names its budget in `deadline_fired`: `caller_deadline` (the caller's
  `budget_ms`) or `source_deadline` (RelayBrain's own default; the caller named none). Selector-v2
  `sourceSearchResponse` declares it; it is present only with the `deadline` reason.
- The broker call itself is unchanged: `search_timeout_seconds` (15 s) in the background, the kept result for
  `result_ttl_seconds`, the pending caps. Get (`/knowledge/get`) is unchanged and still bounded by
  `deadline_seconds` per read.

## Search ratings (knowledge views S9, selector amendment v1.4)

The broker's own per-hit fields are carried to the source wire instead of being dropped. They are additive; `score`
keeps its meaning (RelayBrain's own reciprocal-rank fusion over its rankings).

| Wire field | From | Rule |
|---|---|---|
| `explain.retrievers` | the broker's `retrievers` | `lexical` and/or `semantic`; anything else is dropped |
| `explain.sourceScore`, `sourceScoreMax`, `scoreKind: "kf-weighted-rrf"` | the broker's `score` | only to a **full reader** (every base and every active project compartment in scope; personal compartments are not part of the test), and only when that score is RRF-family: a hybrid answer (both legs, or the legs its hits name when it says it is partial) or the index engine's lexical mode (one leg). A lexical scan (legacy lexical mode, any `fallback` answer) is "not scored". `sourceScoreMax = legs run × 1.2 / 61`, the best possible: first in every leg, canonical. A score above it is not trusted as one |
| `authorityClass` | the path | the broker's layer rule: `knowledge/shared/canonical/` is `canonical`, `knowledge/shared/wrap-ups/` is `wrap-up` |
| `superseded` | the broker's `superseded_by` | `{}` says a newer version exists. `by: {ref, compartment}` is added only when the caller may read that version: it is read through `Service._row` (the driver's own refusal, `admits(current scope, row)`, the filter, the recomputed hash) inside the search's budget, and its release is audited (`allow`, the newer refs). Refused, absent and out-of-budget answer the same `{}` |

**Scores go only to a full reader** (knowledge views amendment v6 item k). The broker ranks over every note its
credential sees, notes the caller cannot open included, so the score of a visible hit drops when a hidden note ranks
above it, and a hidden hit found by a second retriever doubles the maximum. Everyone else gets each hit "not scored"
(`explain` carries `retrievers` only); the rank order (`score`, this service's own fusion over the released hits), the
retrievers and the authority class are unchanged, and the whole answer is the same with and without hidden hits. The
broker's search still returns at most `broker_limit` paths, hidden ones included, so hidden hits can still take places
in that list (a broker search over the caller's own areas would end that; a Knowledge Fabric row).

`include_superseded: true` on the source request (the caller's opt-in) is sent to the broker; otherwise the broker
collapses older versions as before. The two views are cached under different keys.

A store that reports no ratings of its own (FTS, Qdrant, the native PostgreSQL drivers) is described by the legs the
Service fused: `explain.legs` (its rank per leg, each driver's `leg`), and with two or more rankings the fused RRF
against first-in-every-leg (`scoreKind: "rank-agreement"`, `sourceScoreMax = rankings / 61`). One ranking has no score
triple. The native store's stored `authority` (`human-authored | agent-derived`) is not yet sent: reading it at search
time needs a capability function, which is a migration.

## Deferred

- RelayBrain's own lexical index, which would replace the broker's full-vault scan and bring cold searches inside the deadline (card 21e6180d).
- Direct kf-rag semantic calls.
- Project-scoped KF notes are mapped only by `relayhall_project` frontmatter. There is no KF projects index today.

## Validation

- `tests/test_kf_driver.py` uses a synthetic broker double and synthetic identities. It covers:
  - map and settings validation;
  - per-account private fencing, with a consent red proof and a mutation control on the owner-only clause;
  - no read of another account's private note: a foreign get makes zero broker calls, and a search makes no `/v0/note` read under another account's prefix, each with a mutation control that widens the owned-prefix predicate;
  - the per-caller pending cap under the global cap;
  - truthful `source_explain` provenance for external, mixed and CAS-only results;
  - unmapped and misconfigured private directories;
  - shared visibility and the kill switch;
  - base compartments outside lifecycle management;
  - moc/hub exclusion;
  - the categories filter;
  - fenced title and snippet;
  - sha256 with byte-exact continuation and `content_changed`;
  - unverifiable bytes;
  - canonical refs;
  - deadline partial, then the real result;
  - broker failures;
  - the HTTP transport (credential header, no redirects);
  - runtime wiring.
- `tests/test_kf_live.py` is read-only against a live broker. It runs only with `RB_TEST_KF_BROKER` and `RB_TEST_KF_CREDENTIAL_FILE` set, makes one broker search and one Service get of a shared canonical note, and checks the hash. It prints counts and the sha256 only, and its empty identity map keeps private notes out.

## Vault notes door (knowledge views design v5, slice V1)

Off unless the `kf` settings carry `"notes": true`. Then the driver keeps a **vault index** built from the broker's
link graph (`GET /v0/stats/linkgraph`), refreshed by a background thread every `index_refresh_seconds` (600), never on
a request. A failed refresh keeps the previous index until it is older than `index_max_age_seconds` (1800); with no
usable index the reads below answer `503 unavailable`. Other settings: `linkgraph_timeout_seconds` (130),
`linkgraph_max_bytes` (64 MiB), `notes_deadline_seconds` (6, inside the core's 8 s relay timeout). The descriptor
then declares `notes {protocol_version: 1, links: true, list: true}`: the reads that are served once the index carries
the K1 fields. `backlinks`, `neighbourhood` and `edges` are served by the door (backlinks and graph design, slice G2)
but not declared yet: the core refuses unknown `notes` flags until it ships `backlinks` and `edges`, and the
declaration goes out with a descriptor publish (a production act with the lifecycle re-pin). All three answer
`not_available_yet` until the index carries each note's complete wikilink list (K1W, below).

Reads (`src/relaybrain/drivers/vault_notes.py`, HTTP face `src/relaybrain/notes_door.py`), each audited as tool `get`
with at most 25 released refs:

| Route | Request | Answer |
|---|---|---|
| `POST /knowledge/notes/links` | `ref, compartment_id, after?` | the note's outgoing links in body order, `raw` as written (rules below), at most 24; needs K1 |
| `POST /knowledge/notes/backlinks` | `ref, compartment_id, after?` | `{status:"backlinks", start, backlinks:[{ref, title, contentKind, category, compartment}], truncated, after?, retrieval}`: the notes this caller may read that link here, in source path order, at most 24, no total, no `raw`; needs K1W |
| `POST /knowledge/notes/neighbourhood` | `ref, compartment_id, depth? (1, 2), after?` | at most 24 nodes with `depth`, `linked`, `backlinked`; needs K1W |
| `POST /knowledge/notes/list` | `compartment_id?, note_type?, order? (title, path), after?` | at most 24 notes with snippet; needs K1 |
| `POST /knowledge/notes/edges` | `refs` (at most 25) | the links among the held refs this caller may read; needs K1W |

Refusals: a start note that fails the get arms answers the get refusal. `{"status":"refused","code":"not_available_yet"}`
is the answer of links and list when the index lacks the K1 fields (before K1 a hidden link candidate can only be told
by reading it, so the work and the deadline would depend on hidden notes), and of backlinks, neighbourhood and edges
until the index is COMPLETE (`VaultIndex.complete`): K1 and every node carrying the K1W fields `wikilinks` (every
distinct wikilink body as written) and `wikilinks_truncated`, well typed and within the contract's bounds (2,000 bodies,
1,024 characters each); a partly annotated or older graph is not complete (fail closed). The field names live in one
place (`K1W_LINKS`, `K1W_TRUNCATED`). Completeness is read from the broker's answer; no setting turns it on. K1 alone
keeps one edge per (source, the broker's own target) with its first spelling only, and an edge the broker's graph
filter drops is gone for every reader, so per-reader backlinks cannot be computed from it. Every `not_available_yet`
is decided after the request's shape is checked and before the start note is read: the same bytes for every reader
and every note.

**Backlinks, neighbourhood and edges: one per-reader relation.** A body of note A links A to B for this reader exactly
when B is the first candidate of that body (the builder's order) the reader may read now by the index metadata, and
B differs from A. Backlinks are never stored: an inverted name map (each body under its stem / alias key and, for a
body with `/`, its full-path key) is built with the index, and each call resolves the bodies naming the start note
per reader. Candidates are filtered by metadata before the page limit, `truncated` comes from one more admitted
source, only the page's sources are re-read, and the cursor names the last source admitted for this reader on the
page. The neighbourhood walk steps only onto admitted notes and stops after 5,000 admitted visits (`partial`,
`deadline`); hidden notes never count. The read's time limit starts after the index walk and covers the re-reads
only (so a partial answer never depends on how many hidden notes were walked). The last two cursor and deadline
rules follow the independent design read's amendments A1 and A3, pending the owner's ratification.

**Release: metadata decides, the re-read confirms.** Candidates are filtered before the page limit (path mapping,
owned prefix, `admits`, and with K1: `relayhall_project`, `clawboard_project`, `tombstoned`, `retracted`). The
page's nodes (at most 24) are re-read through the note read; a document path also gets its `--tombstone.md` probed.
At most 25 note reads per answer, 49 with document notes. A refused re-read drops the node, marks the answer
`partial` (with K1) and is never replaced. An index project id on a note outside `knowledge/projects/` and outside a
`moc-` note can only hide it, never make it readable.

**Partial reasons are the selector-v2 ones** (`contracts/selector-v2.schema.json` `$defs.retrieval`: store-unavailable,
deadline, acl-stale, ingest-stale), the list the core enforces:

| Cause | Reason |
|---|---|
| the re-read disagrees with the index: 403/404 (deleted, moved, retired), another compartment or project, retracted since, the filter no longer admits it | `ingest-stale` |
| the per-answer read bound or the deadline ran out | `deadline` |
| the broker could not answer (transport, 5xx) | `store-unavailable` |
| a released node's compartment left the caller's own scope during the read (`notes_door._recheck`) | `acl-stale` |

Every "not readable now" cause is one reason, so a reason never says whether a note was deleted, moved, retracted or
became hidden. Reasons are sorted, so equal causes are equal bytes. `notes_door.checked` is the one choke point: every
notes answer (links, list, neighbourhood, edges and their refusals) and every get answer is validated against the
contract before it leaves; anything else becomes `503 unavailable`.

**Outgoing links: a hidden target and a link to nothing are one state.** Every wikilink of the body is a candidate at
its body position, and the `after` cursor is the body position of the last link considered. With K1 the metadata hides
an unreadable target, so neither a hidden nor a dangling link takes a page slot. The paged answers a caller gets are
byte-identical whether a note it cannot read exists or not.

**Link names resolve per reader** (amendment v6 item j). A wikilink's candidates are the notes the broker's builder
would match, in the builder's real order (its resolver, as the code does it): the full relative path is tried first
(only when the link has a `/`), and the builder's full-path map keeps the LAST note with that path key; then one map
that stems and aliases SHARE, filled note by note in the builder's note order, where the FIRST note whose stem or alias
matches wins (so an earlier note's alias beats a later note's stem; this is the "full path, then stem, then alias" of
the design, stated as the code does it). The link goes to the first candidate the caller may read now by the K1
metadata, and is unavailable when there is none; only the chosen target is re-read (a refusal there is partial, never
replaced), so the bound stays 25 note reads, 49 with probes. A hidden note that shares a name with a readable one never
shadows it, the answer is the same whether the hidden note exists or not, and a caller who can read every candidate
gets the broker's (Obsidian's) target. The start note counts as readable for its own name (a self link, no entry).

**Curator notes** (`moc-`/`hub-` stems): `get` serves the raw body only to a full reader of that note (every base and
every project compartment in scope, and every wikilink of the note resolving through the index); others are refused
and read the note's readable targets through `links`. A `hub-` note is titled `Topic hub` with an empty snippet for
non-full readers wherever it is released. The local graph (`neighbourhood`) never walks onto a curator note for a
non-full reader: the native door re-reads every graph node under the `get` rule, so such a node could never be
released there (it is left out without placeholders, as a hidden note is, so depth-2 notes reachable only through
an omitted curator note are absent from a non-full reader's local graph; `links` and `backlinks` continue to release
`hub-` entries as `Topic hub`). Even for a full reader, a curator note with an unresolved wikilink cannot pass `get`
(`note_full`) and is omitted from `neighbourhood` walks rather than failing the graph, and `neighbourhood` reads and
confirms nodes uncached (`cache=False`) so its confirmation matches `hydrate`. A `moc-` note carrying
`relayhall-project-id` maps to that project's compartment; one carrying `clawboard-project-id` goes only to full
readers. `raw` is withheld from non-full readers for links to or from curator notes, and from everyone for links of a
note the index marks retired.

Tests: `tests/test_vault_notes.py` (a broker double whose graph is built in the test, not by the code under test) and
`tests/test_vault_notes_live.py` (a real broker process over the Knowledge Fabric K1 fixture vault; runs only with
`RB_TEST_KF_VAULT_BROKER` set to a loopback URL and `RB_TEST_KF_VAULT_CREDENTIAL_FILE`).
