# Governor v0 wire contract (RelayBrain side)

The RelayBrain half of the RB-11 Governor v0 write wire, written from the code: `src/relaybrain/governor.py`
(handler), `security._verify_write_assertion` (verifier), `Control.write_scope` / `Control.write_event`
(authority and ledger), `http.py` (routes). The core half is the RelayHall core's write-door contract v1
(`docs/contracts/knowledge-v2/write-door-v1.md` in the core repository). The two texts are versioned
separately and must agree field by field on the commit answers (section 4), the refusal set and statuses
(section 5) and the deadline (section 1). Design: RB-11 Governor v0 (ratified 11 Oct 2026), C.2, C.3, C.7,
C.8, C.11, C.16. Narrative, controls and their tests: `docs/governor.md`.

Every value below is a protocol constant or a configuration default; no deployment value is recorded here.

## 1. Transport

| Item | Value |
|---|---|
| Base | `<source gateway>/knowledge/write` (the source's existing gateway; the core's write endpoint) |
| Routes | `POST /knowledge/write/propose`, `POST /knowledge/write/preview`, `POST /knowledge/write/commit` (POST only: another method is 403 at the gateway and 405 at the source; another path is 404). The routes exist only when the deployment config has a `governor` block. |
| Channel | `Authorization: Bearer <source channel secret>`, the read pair's channel; missing or wrong is 401 `{"error":"refused"}` from the channel middleware |
| Body | a JSON object, `Content-Type: application/json`, at most 1 MiB (gateway 413; source 413) |
| Gateway | three POST-only `location =` blocks beside the read pair, before the catch-all 404, under the same allow-list (`deployment/governor/gateway-write-locations.conf`, `proxy_read_timeout 9s`) |
| Deadline | The core dials with an 8 s timeout. RelayBrain bounds each request to `request_deadline_seconds` (default **7 s**), counted from the verified assertion. Every broker call (capture or update preview, commit) runs with `min(kf_timeout_seconds, remaining)`; the commit read-back runs with `min(deadline, now + kf_timeout_seconds)` and never past the deadline. A read-back that cannot be dialled inside the deadline, or that answers after it, is a failed read-back: `commit_unverified` (section 4), never a late `committed`. So a whole commit answers inside the core's 8 s, and the gateway's 9 s stays above both. |

A body that is not a JSON object, or a `protocol_version` other than the integer `1`, is 400 `content_invalid`.

## 2. The write assertion (C.3)

JWS compact, signed by the core's knowledge assertion key. Header:
`{"alg": "EdDSA", "kid": <a kid the source pins>, "typ": "rh-knowledge-write-assertion+jwt"}`. The kid is one
of the SAME pinned assertion keys as reads (`public_key_files` in the source config).

| Claim | Rule (each enforced; any failure is 403 `assertion_invalid`) |
|---|---|
| `iss` | the source's configured issuer |
| `aud` | the source's configured audience (the Service id) |
| `act` | `"relayhall-core"` |
| `sub` | a non-empty string (the pairwise subject); it must resolve to a snapshot account |
| `grp` | a list of at most 256 strings of at most 256 characters (the minimised relevant groups) |
| `iat`, `nbf`, `exp` | integers; `nbf == iat - 10`; `0 < exp - iat <= 60` (the core signs `exp = iat + 30`); verified with 10 s leeway |
| `jti` | a non-empty string of at most 256 characters, used ONCE: a second request with the same `jti` is refused (table `write_jti`, kept to `exp + 10 s`) |
| `op` | exactly the endpoint's verb: `propose`, `preview` or `commit` |
| `tsk`, `prj` | both present or both absent; when present, lowercase canonical UUID strings (never null). Present means task context: `tsk` the task, `prj` its project, attested by the core, never taken from the request body. |
| `via` | optional string (`"session"`, `"connector"`, `"agent"`). On the native target, `via == "session"` stamps `authority: human-authored`; any other value or absence stamps `authority: agent-derived`. Its ABSENCE also marks a core that predates D-2: that propose may carry no `retire`, `links` or `nonce` (`content_invalid`) and its body's link syntax is not parsed. |

The read verifier refuses this `typ` and this verifier refuses the read `typ` (a read-typed token carrying
every write claim is `assertion_invalid`). The `sub` of a preview or a commit must equal the propose `sub`
(otherwise `proposal_expired`, the same answer as an unknown proposal). The task context of a proposal is
the PROPOSE assertion's; `tsk`/`prj` on preview and commit are verified, recorded in the ledger and not
compared with the proposal's (the core re-attests the proposing context on both).

## 3. Requests (C.2)

Unknown keys are refused (`content_invalid`). `kind` is reserved for attachments and refused in v0.

| Verb | Body |
|---|---|
| propose | `protocol_version: 1`, `assertion` (op `propose`), `title` (1-200 characters), `content` (UTF-8, at most 262 144 bytes, first non-blank line not `---`), `note_type` (`[a-z][a-z0-9-]{0,31}`, default `note`), `tags` (at most 16, each `[a-z0-9-]{1,32}`), `target` (`{"kind":"default"}` \| `{"kind":"personal"}` \| `{"kind":"compartment","id":<opaque id, at most 128>}` \| `{"kind":"shared"}` \| `{"kind":"project","id":<lowercase RelayHall project UUID>}`; absent = default; see "Named targets (KF-CUT-T)"), `basis` (at most 25: `{"ref","compartment"}` of this source or `{"source","compartment"}` of another), `revision_of` (`{"ref","compartment"}`, optional), `expected_revision` (`"absent"` without `revision_of`; the 64-hex sha256 the caller read with it), `retire` (optional boolean; `true` requires `revision_of`, native target only), `nonce` (optional 1-128 ASCII `0x21..0x7e` client idempotency key), `links` (optional array of `{handle_sha256, ref, compartment}` for `rh-handle:<h>` links in `content`, at most 200 total governed links, native target only) |
| preview | `protocol_version: 1`, `assertion` (op `preview`), `proposal_id` |
| commit | `protocol_version: 1`, `assertion` (op `commit`), `proposal_id`, `preview_digest`, `expected_revision` |

`target` default: task context gives the `prj` project compartment, no task context the caller's personal
compartment (a project is never chosen for the caller). E854: without task context a write may still go into a project
the caller NAMES (`{"kind":"project","id"}` or the project's opaque compartment id), or into the stored note's own project
for an update or retire, when that project is already in `W(account)`; see "Implicit basis (E854)" below. A1 (E258):
the shared area is named by the opaque id of the base compartment `kf:shared`; it is
writable only for an account on the shared-area writer list (section 9: the applied lifecycle snapshot's
`shared_writers` element when it carries one, else the deployment's `governor.shared_notes.accounts`), only
without task context, and only in the root of `knowledge/shared/`. With `revision_of`, `target` must be absent or resolve to the stored note's compartment. A basis
handle of another source is unresolved and bounds the audience to the caller.

### Named targets (KF-CUT-T)

Two naming aliases, so a client never needs an opaque compartment id:

- `{"kind":"shared"}` resolves to `kf:shared`, the row `{"kind":"compartment","id":<kf:shared id>}` names.
- `{"kind":"project","id":<RelayHall project UUID>}` resolves to the ACTIVE compartment of exactly that project
  (the row `default` resolves to in that project's task context).

They change no authority: the resolved row then goes through the same checks as the opaque form (the compartment
must be active and writable: W(account), the shared-area writer list, the INTERSECTION rule). Every refusal is the
one the opaque form gives: an unlisted account, an ungranted, unknown or archived project are all
`target_not_writable` (no existence oracle); `shared` in task context is `audience_exceeds_basis`. A project
(named or opaque) without task context is decided on the project-write basis (E854, below), the same for both forms. With
`revision_of`, a named target must resolve to the stored note's compartment, else `target_not_writable`.
The RelayHall core sends `"shared"` and `{"projectId"}` from its callers as these two shapes.

### Implicit basis (E854)

The implicit basis of the INTERSECTION rule is decided once, at propose, after the target and `W(account)` checks, and
stored with the proposal (`basis_kind`); preview and commit re-check the STORED kind under the current snapshot and
never re-infer it:

| Kind | When | Implicit basis |
|---|---|---|
| `task` | the assertion carries `tsk`/`prj` | the `prj` project compartment (whatever the target) |
| `project_write` | no task context; the target is a project compartment in `W(account)` | that project compartment |
| `shared` | no task context; the target is `kf:shared` (A1) | `kf:shared` |
| `personal` | no task context otherwise | the caller's personal compartment |

`project_write` adds no authority: the caller already holds a knowledge write grant (and a read grant) on that project's
compartment in the signed lifecycle snapshot, so it gains nothing it could not reach through a Task in the same
project, and `W(account)` itself does not widen. It covers a capture, an update and a retire of the caller's own note
(the own-note stamp and the compare-and-set are unchanged). A declared basis still binds (INTERSECTION): a project
target with a declared private note is `audience_exceeds_basis`, reachable only after the `W(account)` check. A proposal
decided as `project_write` whose project leaves `W(account)` before commit is `target_not_writable`; one whose readers
change is `audience_changed`; it is never re-based on another kind. The answer carries the kind as
`audience.basis.kind`. A project note written this way carries `relayhall_project` and no `relayhall-task-id`, and its
relay requests carry `X-KF-Relay-Project` and no `X-KF-Task-Id`.

## 4. Answers

### propose and preview, 200

```json
{"protocol_version": 1, "status": "proposed",
 "proposal_id": "<uuid4>", "preview_digest": "<64 hex>", "expires_at": "YYYY-MM-DDTHH:MM:SSZ (now + 540 s)",
 "content_base64": "<the exact bytes the broker will write, frontmatter included>",
 "content_sha256": "<64 hex over those bytes>", "byte_length": 1234,
 "target": {"compartment": {"id": "<uuid>", "label": "<at most 128>", "kind": "personal|project|base"}},
 "audience": {
   "rule": "intersection",
   "relayhall": {"compartment": {"id": "...", "label": "...", "kind": "..."},
                 "readers": {"accounts": ["<account labels, sorted>"], "groups": 0}, "owner_only": true},
   "knowledge_fabric": {"class": "private:<actor>" | "base", "sentence": "<plain-language KF-plane readers>"},
   "basis": {"kind": "task|project_write|shared|personal", "implicit": "<label>", "declared": 0, "resolved": 0,
             "unresolved": 0},
   "writers": "RelayBrain Governor (one Knowledge Fabric credential) on behalf of RelayHall accounts"},
 "expected_revision": "absent", "snapshot": {"generation": 42}}
```

A preview answers the same shape re-resolved under the current snapshot; a changed audience gives a new
`preview_digest` (the stored digest is replaced and the commit must carry the new one).

For a shared-area target (A1, `kind: "base"`; owner ruling E260(2)) the audience block opens with one plain
sentence, and its writers line names the approved shared-area list (the list that decided, section 9: the
snapshot's `shared_writers` element or `governor.shared_notes.accounts`; the count and each account id cut to 8
characters, sorted):

```json
"audience": {
  "statement": "Shared area: everyone can read this note (every RelayHall account this source admits and every Knowledge Fabric reader credential); it is never private. Writers: the approved shared-area list (1 account: 0123abcd\u2026)",
  "rule": "intersection", "relayhall": {"...": "as above, readers = every active account"},
  "knowledge_fabric": {"class": "base", "sentence": "..."}, "basis": {"...": "as above"},
  "writers": "RelayBrain Governor (one Knowledge Fabric credential) on behalf of the approved shared-area list (1 account: 0123abcd\u2026)"}
```

Two listed accounts read `(2 accounts: <8>\u2026, <8>\u2026)`. Personal and project previews carry no `statement`
and keep the `writers` line shown above, byte for byte. The statement and the writers line are preview text: they
are not in `content_base64` (the note bytes the commit writes and reads back) and not in `preview_digest`, so a
change to the approved list changes the wording of an open proposal but never its digest.

For Governor writes the broker derives the signed S1 frontmatter values from the relay stamps: `owner`
is the RelayHall account principal id behind `captured-by: relaybrain/<account>`; `group` is
`relayhall_project` for project notes and is absent for personal and shared (A1) notes. The caller supplies body-only
content and cannot choose either field. RelayBrain checks these lines in the exact rendered preview,
including their absence where applicable. `content_base64` and `content_sha256` cover the complete
frontmatter, newlines and body; the commit read-back must match those preview bytes. Existing notes are
not backfilled.


`preview_digest` = `sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())` over
`{"proposal_id", "content_sha256", "target_compartment_id", "expected_revision", "relayhall_readers",
"knowledge_fabric_class"}`, where `relayhall_readers` is the sorted list of `user:<id>` / `group:<id>`
read-grant subjects of the target (`"*"` for a base compartment; the only base target is `kf:shared`, A1) and
`knowledge_fabric_class` is `private:<actor>` or `base`. No generation and no `acl_version`.

### commit: the two answers that name the written note

Both are built by ONE function, `governor.commit_compartment(target)`, so their `compartment` cannot
disagree.

| Field | `committed` (200) | `commit_unverified` (502, a refusal) | Core side (write-door v1, section 4) |
|---|---|---|---|
| `protocol_version` | `1` | `1` | must be `1` |
| `status` | `"committed"` | `"refused"` | the shape decides success or refusal |
| `code` | absent | `"commit_unverified"` | a closed-set code at its own status |
| `ref` | `kf:<percent-encoded vault path>` | the same ref, the note that was written | 1-2048 characters; sealed into the handle (`r`) |
| `compartment.id` | the target compartment's opaque id | the SAME id | a lowercase canonical UUID; sealed into the handle (`c`) |
| `compartment.label` | the target's label, cut to 128 characters | the SAME label | optional, a string of at most 128 characters |
| `sha256` | the 64-hex sha256 of the written bytes | absent | 64 hex |
| `committed_at` | `YYYY-MM-DDTHH:MM:SSZ` | absent | an instant |

```json
{"protocol_version": 1, "status": "committed", "ref": "kf:<path>",
 "compartment": {"id": "<uuid>", "label": "<label>"}, "sha256": "<64 hex>", "committed_at": "YYYY-MM-DDTHH:MM:SSZ"}

{"protocol_version": 1, "status": "refused", "code": "commit_unverified", "ref": "kf:<path>",
 "compartment": {"id": "<uuid>", "label": "<label>"}}
```

`committed`: the broker wrote the note and the read-back, under the caller's current scope and inside the
request deadline, returned bytes whose sha256 equals `content_sha256`, in the target compartment. The core
seals `{s: <source id>, dv: <descriptor version>, c: compartment.id, r: ref}` and returns the handle with
`sha256`.

`commit_unverified`: the broker wrote the note (the commit answered 200 with the proposal's path) and the
read-back did not verify it: the bytes differ, the read was refused or failed, the request deadline was
spent before the read-back could be dialled, or the read answered after the deadline. RelayBrain closes the
proposal (`unverified`) and appends a `write-anomaly` ledger event. The answer carries `ref` and
`compartment`, which the core needs to seal the flagged revision into a readable handle; without
`compartment` the core cannot seal it. A further commit of that proposal is `proposal_expired`.

A repeated commit of a committed proposal (a fresh assertion, a new `jti`) returns the stored `committed`
answer unchanged and makes no broker call (C.8 step 8).

## 5. Refusals (C.11): one shape, a closed list

`{"protocol_version": 1, "status": "refused", "code": "<code>"}`. Only `commit_unverified` carries more:
`ref` and `compartment` (section 4). No other code carries any other field.

| Code | HTTP | When | Broker touched |
|---|---|---|---|
| `assertion_invalid` | 403 | typ, kid, key, iss, aud, act, lifetime, op, `tsk`/`prj` shape, a replayed `jti` | no |
| `unavailable` | 503 | principal unknown or inactive, stale binding or ACL, a denied or expired snapshot; a ledger append failed; the broker unreachable or out of time; the broker preview cap; the global open-proposal ceiling (section 6) | no / attempted |
| `target_not_writable` | 403 | any target outside `W(account)` (another account's personal compartment whether or not its owner has an identity-map entry, a project without write and read, an unknown id, a base compartment); an update whose target is not its stored compartment; a `revision_of` the caller cannot read; broker `project_unmapped` / `scope_denied` | no (yes for the broker codes) |
| `no_private_scope` | 403 | the caller's OWN personal target (default, or named by id) with no identity-map entry; never for another account's compartment | no |
| `audience_exceeds_basis` | 403 | INTERSECTION, on the RelayHall plane or the Knowledge Fabric plane | no |
| `basis_unreadable` | 403 | a this-source basis item the caller cannot read now, or in another compartment than declared | no |
| `not_own_note` | 403 | an update of a note not stamped `captured-by: relaybrain/<same account>` | no (yes when the broker refuses it) |
| `content_invalid` | 400 | shape, sizes, frontmatter in content, bad title / tags / type, unknown keys, `kind`, `protocol_version` | no |
| `content_secret_suspect` | 403 | the pre-scan over title and content (C.11 as amended by E140): a PEM header, a JWT shape, `X-KF-Credential` or `Bearer` followed by a token of 16+ characters (the bare words pass), the RelayHall credential shape `rh_<env>_<key id>.<secret>`, a bare 64-hex value its block does not mark as a digest (or one right after a credential label), or a bare token of 32+ characters whose entropy and case mixing are a random token's against its own alphabet (and, judged as it would be alone, each 40+ run inside it that is not mixed-case itself, above 4.5 bits as before E140 or random against its own alphabet, and the value it assigns with `=`) (docs/governor.md, "Secret pre-scan") | no |
| `audience_changed` | 409 | commit: the re-resolved digest differs from the stored one (preview again) | no |
| `preview_mismatch` | 409 | commit: the caller's digest or `expected_revision` differs from the proposal's | no |
| `revision_conflict` | 409 | broker CAS at preview or commit, or the stored note vanished | yes (refused by the broker) |
| `proposal_expired` | 410 | an unknown, foreign-`sub`, expired (540 s), closed or post-restart proposal; the broker preview gone | maybe |
| `egress_blocked` | 403 | the broker's private-marker scan | yes (refused) |
| `daily_cap` | 429 | the broker relay cap; the per-account open-proposal ceiling; the per-account daily commit quota (section 6) | yes / no |
| `commit_unverified` | 502 | section 4 (`ref` and `compartment` returned; ledger `write-anomaly`) | yes (written, flagged) |
| `internal_error` | 500 | the broker rendered other stamps than C.10 (no proposal is kept); an unexpected broker answer at preview or commit | yes |
| `reserved_name` | 403 | A1: a capture title whose broker slug starts `moc-` or `hub-` (checked before any broker call, so no broker preview exists), or the broker rendered a path whose file stem starts so (any target kind; no proposal is kept), or refused such a slug with the relay code `reserved_name` | nothing written; no broker preview for a title the slug rule catches |
| `link_not_readable` | 403 | D-2: a governed note link in `content` is unreadable under the caller's read scope, absent, retired, erased, or in another compartment than declared | no |
| `link_revision_required` | 400 | D-2: a governed `relayhall:report/<id>` or `relayhall:task/<id>` link in `content` omits `@<revision>` | no |
| `link_revision_invalid` | 400 | D-2: a governed report or task link's `@<revision>` is malformed (`<64-hex>` for report, `stream:<uuid>` for task) | no |
| `unsupported_on_target` | 409 | D-2: `retire: true` or governed links proposed on the `kf` target | no |

Broker relay codes map to these, and the ledger keeps the broker code in `kf_code`: `cas_conflict` and
`not_found` to `revision_conflict`; `project_unmapped`, `scope_denied` to `target_not_writable`;
`not_own_note` to `not_own_note`; `preview_cap`, `writes_disabled` to `unavailable`; `preview_unknown`,
`preview_expired` to `proposal_expired`; `egress_blocked`; `daily_cap`; `reserved_name` to `reserved_name`;
anything else to `internal_error` (or `unavailable` for a 401 or a 5xx).

## 6. Ceilings (C.16 and the RelayBrain quotas)

| Ceiling | Default (config key, allowed range) | Answer | Ledger reason |
|---|---|---|---|
| open proposals per account | 20 (`open_per_account`, 1-20) | 429 `daily_cap` | `open_ceiling` |
| commits per account per UTC day | 100 (`daily_commits_per_account`, 1-400) | 429 `daily_cap` | `daily_cap` |
| open proposals, all accounts | 40 (`open_total`, 1-49: below the broker's preview cap of 50 per credential, which every account shares behind the one relay credential) | 503 `unavailable` | `open_ceiling` |
| broker relay writes per day | the broker's relay cap | 429 `daily_cap` | `daily_cap` (`kf_code` `daily_cap`) |
| proposal life | 540 s (`proposal_ttl_seconds`, 30-540; below the broker's 600 s preview life) | 410 `proposal_expired` | `proposal_expired` |
| request deadline | 7 s (`request_deadline_seconds`, 0.5-30; keep it below the core's 8 s dial) | section 1 | - |
| content, title, tags, basis, links | 262 144 bytes, 200 characters, 16, 25, 200 | 400 `content_invalid` | `content_invalid` |

The core reads a 429 from its status alone, so the open-proposal ceiling and the daily quota both reach
the caller as `daily_cap`; the ledger reason tells them apart. An "open" proposal is one in status `open`
whose 540 s have not run out.

## 7. Audit join keys (C.15)

RelayBrain ledger event kind `write` (schema 2 since E854; schema 1 had no `basis`): `decision_id`, `op`, `phase`
(`decision` | `write-intent` | `write-commit` | `write-anomaly`), `decision`, `reason`, `kf_code`, `jti`, `sub`,
`account`, `proposal_id`, `target_compartment`, `audience_digest`, `content_sha256`, `kf_path_sha256`, `task`,
`project`, `basis` (`task` | `project_write` | `shared` | `personal`, or null before a verb has decided it), `generation`,
`acl_version`. Rows written as schema 1 stay in the chain unchanged; the chain hashes each stored body as it is. Joins: the core's `assertion_jti` = `jti`; `decision_id` = the broker audit's
`relay_decision` (the propose decision on the broker's capture or update preview, the commit decision on
the broker commit); the account id in all four (the core row, the ledger, the broker entry, the note stamp).
Every refusal also writes a `decision` / `deny` event; an assertion that fails verification is recorded
without `jti` and `sub` (unverified claims are never recorded); a replayed `jti` passed verification and is
recorded.

## 8. The relay wire to Knowledge Fabric (for the record; RelayBrain only)

`X-KF-Credential: <governor relay credential>` plus `X-KF-Relay-Account`, `X-KF-Relay-Decision`, exactly
one of `X-KF-Relay-Actor` (personal) / `X-KF-Relay-Project` (project) / `X-KF-Relay-Area: shared` (A1, the
shared root), and `X-KF-Task-Id` in task context only (a project write without a Task, E854, sends none).
`POST /v1/capture/preview {title, content, target_scope: private|project|shared, note_type, tags}`;
`POST /v1/update/preview {path, new_content, expected_sha256, title, note_type, tags}`;
`POST /v1/write/commit {preview_id}` (account-bound). Relay refusals carry `{"detail": {"code": ...}}`.
RelayBrain never returns the broker preview id, and the caller never supplies or sees a broker credential.

## 9. Lifecycle snapshot element `shared_writers` (549cc51f)

The RelayHall core's signed lifecycle snapshot (`typ` `rb-lifecycle-snapshot+jwt`; the core's half is its
lifecycle exporter contract, `docs/contracts/knowledge-v2/lifecycle-exporter.md` in the core repository) may
carry one more top-level key, the organisation-wide shared area's writer list:

```json
"shared_writers": [{"scope": "organisation", "accounts": ["<account id>", "<account id>"]}]
```

| Rule | Value |
|---|---|
| Presence | Optional. Absent: the snapshot says nothing about writers and RelayBrain's configured fallback decides (`governor.shared_notes.accounts`, this transition release only). Present: the element decides and the fallback is ignored. |
| Shape | A JSON array. Each item is an object with exactly the keys `scope` and `accounts`; `scope` is a string and appears at most once; `accounts` is an array of strings without duplicates. |
| Scope | Only `"organisation"`. Another scope refuses the snapshot (verifier code `shared_writers_scope_unsupported`). Per-group spaces (card ca241314) widen the list; RelayBrain ships the widening before the core emits a new scope. |
| Ids | Every id is the `id` of an entry of the SAME snapshot's `accounts` array with `active: true`. The exporter emits only ids present in its exported, active, human accounts (F3). |
| Empty | `[]` or `[{"scope": "organisation", "accounts": []}]`: nobody writes the shared area. |
| Malformed | Any violation refuses the WHOLE snapshot as every other malformed shape does: the lifecycle is denied and every read (`refused`) and every write (`unavailable`, ledger reason `snapshot_refused`) is refused until a well-formed snapshot is applied. Never a fallback to the config list. |
| Strict item keys | A key added to an item later refuses the snapshot on an older RelayBrain, so RelayBrain ships any such change first. |
| Latency | The core exports every 15 s and RelayBrain refreshes every 5 s; propose, preview and commit each re-resolve, so a removal takes effect at the next verb after the next applied snapshot (about 15 s plus 5 s). |
| Ordering | The core may emit the element before RelayBrain reads it: this consumer tolerates unknown top-level keys. The PostgreSQL consumer (prepared, not active) refuses any top-level key outside its exact set, this one included. |
| Reads | The element never grants or narrows READ: the shared area stays readable by every account the source admits. |

No wire change for the three verbs: the same codes, statuses and `preview_digest` inputs. The writers line of a
shared-area preview names the list that decided.

## Changes

- 549cc51f (16 Oct 2026, owner rulings E298, E299, E310): the shared-area writer list arrives as the optional
  lifecycle snapshot element `shared_writers` (section 9), validated strictly (a malformed element denies the
  whole snapshot, reads included) and kept per applied generation. While the applied snapshot carries it, it
  decides `kf:shared` in W and the writers line, and `governor.shared_notes.accounts` is ignored; without it the
  config list decides as before (transition release; a later release removes the key and its preflight refuses
  it). The verbs' codes, statuses and digest are unchanged.
- A1 (14 Oct 2026, owner ruling E258(2)): non-project notes. The base compartment `kf:shared` may be a target
  for accounts listed in `governor.shared_notes.accounts` (absent: nobody), without task context, in the root
  of `knowledge/shared/` only; `target.compartment.kind` may be `base`; stamps `visibility: shared`, `owner`
  = the account, no `group`; relay header `X-KF-Relay-Area: shared`; a new code `reserved_name` (403) for a
  rendered `moc-`/`hub-` file stem in any compartment. The core's write-door text must accept the kind
  `base` in a proposal answer (its proposal validator lists `personal` and `project` only), and the
  Knowledge Fabric relay class must accept the shared area; both are changes outside this repository.

- r6 (12 Oct 2026, E140 final): r5's parity held for a token alone, not in context. r5 judged letter case
  over the whole piece, so a name, a key or a path joined to a token by `=` or `/` (`SESSION_SECRET=<token>`,
  `Docs/Keys/<token>.txt`) made it mixed-case and switched the pre-E140 run rule off: such single-case tokens
  were refused 18-74% of the time where the pre-E140 rule refused them alone 86-98%. The case is now the
  run's own; each single-case run of 40+ is also judged against its own alphabet, and so is the value of each
  `name=value`: after a key or in a path a token is refused at least as often as the pre-E140 rule refused it
  alone (96.8-99.98% on those shapes). A mixed-case token inside a lower-case path or a URL path is still
  judged with the path around it (declared limit, `docs/governor.md`). Same code, same status.
- r5 (12 Oct 2026, E140 review): the token rule is no weaker than the pre-E140 rule on any token shape ALONE
  (r6: not after a key or in a path, corrected there). A
  piece is judged against its own alphabet (the expected entropy of a random string over the classes it uses,
  minus 0.4 bits, never above 4.5 bits; case mixing at least 0.56 of the mixing expected for those classes),
  and the pre-E140 run rule (40+ characters above 4.5 bits) is kept for pieces that are not mixed-case. r4's
  bar over 64 symbols with an absolute mixing floor of 0.35 passed about half of the 64-character base36
  tokens and nearly all of the 64-character base32 tokens the pre-E140 rule refused. The digest vocabulary that lets a 64-hex value pass, and the base64
  digest label, are matched as words (a word start or a camelCase hump, then a word end or a hump): a word
  that merely contains one (spin, hashtag, indigestion, sealed) marks nothing. Same code, same status.
- r4 (12 Oct 2026, owner ruling E140, C.11 amended): `content_secret_suspect` also refuses a bare credential
  value: the RelayHall credential shape, a bare 64-hex value its block does not mark as a digest (or one
  right after a credential label), and a bare token of 32+ characters whose entropy (above the expected
  entropy of a random base64 string of its length minus 0.5 bits) and case mixing (0.35 or more) are a random
  token's. The base64 and base64url run rule (40+ characters above 4.5 bits) is replaced by that token rule.
  Same code, same status, no new code; the ledger keeps the reason class only. Thresholds, exemptions and
  the false-positive measurement: `docs/governor.md`, "Secret pre-scan".
- r3 (12 Oct 2026): `commit_unverified` carries `compartment {id, label}` beside `ref`, from the same
  builder as the `committed` answer (the core seals a flagged revision only when both are present). The
  commit read-back is bounded by the request deadline: it ran to `max(deadline, now + kf_timeout)`, up to
  4 s past the deadline while the core dials with 8 s; it now runs to `min(deadline, now + kf_timeout)`, and a
  read-back that cannot finish inside the deadline is `commit_unverified`. The default
  `request_deadline_seconds` is 7 (was 8). This text is committed beside the code.
- r2: one refusal code (`target_not_writable`) for another account's personal compartment.
- r1: the three verbs, the write assertion, the refusal set and the ledger event.
