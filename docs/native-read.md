# Native read candidate

This private candidate exposes POST /knowledge/search and /knowledge/get using the accepted v2 JSON contract. Configure distinct Service owner-plane endpoints. Both require the source-pinned Authorization bearer channel and a fresh JSON assertion; caller credentials never pass through. /mcp is a channel-protected FastMCP adaptation of the same Guardian, not a standalone human bearer service.

Run relaybrain-source --config /private/config.json. Configuration contains paths to channel-secret and public-key files, issuer/audience, control_db, cas, categories and bounded drivers. Runtime reads secret files remotely; no secrets in Git. FTS is a second contract driver. qdrant-fixture uses an explicitly synthetic query_vectors map and the existing Qdrant1.12.4 REST API; it does not generate or migrate production embeddings. It is a loopback-only synthetic driver: runtime.build refuses any configuration that declares it, before any state is created, unless the caller passed --allow-synthetic-fixture (accepted on a loopback bind only), so the image entrypoint can never load it. A query text with no entry in query_vectors yields no candidates: no store request and no failure reason. Optional Qdrant JWT remains off. No ingestion, note writes or production ownership backfill exists.

Trusted control reconciliation automatically consumes a separately signed atomic lifecycle snapshot on startup and every5seconds when configured. Control.bind/ensure/grant/revoke/deactivate remain operator library methods, not remote tools or search side effects. ensure atomically creates stable personal/project Compartments and owner grants; explicit reciprocal consent grants are separate. Repeated same stable key preserves identity; disabled Compartments remain disabled. Project user/group read/write are separate. Role names carry no content authority. Supply verified stable issuer-subject mappings through this control seat only.

CAS revisions and fixtures must already exist in the isolated test environment. Native search/get cannot create content. Engine results are references only, payload bytes come from hash-verified CAS, and current ACL is checked before release. Control and access events form a SQLite hash chain. Production adoption is blocked on full recovery and governed import/migration.

Limits: no standalone token exchange, no JWKS network rotation, no optional DB JWT, no production embedding model adapter, no advanced ranking. Native source search applies basic ACL-first internal RRF with k=60 and deterministic reference tie-breaking; advanced ranking remains parked. Driver count8/concurrency4/deadline3s and25results; source GET256KiB window with16MiB document ceiling. Search titles/snippets fenced, labels consumed by core as untrusted text. Core handles source grouping, handle sealing and client continuation.

Required deployment gates: exact candidate CI and licence/SBOM review, actual isolated Qdrant and native RelayHall DEV tests, independent review, complete recovery proof and TST review. This package is not production accepted.

## Deployment overlay contract
Image entrypoint reads /run/relaybrain/config.json; bind non-root UID10001. Mount config and channel/public-key files read-only; control_db and CAS use isolated synthetic volumes. Qdrant URL belongs to isolated network, no production endpoints. Internal port8765 only; reverse proxy TLS and exact allowed core reachability required outside host loopback. GET /healthz requires the same channel Authorization. It returns `{"ready":false,"reason":"lifecycle_refresh_failed"}` with HTTP 503 if the initial lifecycle snapshot or a periodic five-second refresh fails, or if the refresh thread stops. A successful retry restores readiness. Restoring write access means every `control.db*` file: a connection opened while control.db was read-only leaves a `control.db-shm` with the same read-only mode, and the refresh keeps failing (and `/healthz` stays 503) until that file is writable again too. SQLite's busy timeout can add up to five seconds to failure detection. This health state does not change snapshot authorization: a failed generation never commits, while an ordinary writable snapshot denial retains its existing audit and ACL-version behavior. Never put secret values in compose env, Git or logs. Root owns DEV/TST deployment overlay review. Docker base is pinned Python3.11-slim digest; local tests currently Python3.10, image tests required.

## Automatic lifecycle configuration
Required lifecycle object for normal deployment: {snapshot_file, public_key_files:{kid:path}, config_version}. Only the explicit loopback synthetic fixture mode described below may omit it. Consumer uses configured issuer/audience and a distinct pinned lifecycle public key. File is produced by the RelayHall owner-plane exporter under the accepted lifecycle v0.2 contract. Exact snake-case schema, generation/digest replay checks and stale-expiry dominance apply. Missing/invalid/expired snapshots deny managed access while preserving retained records. Reconciliation is one durable SQLite transaction; personal owner grants, explicit peer consents and independent project user/group grants publish atomically.10k total entities are bounded. The normal entrypoint refuses missing lifecycle before opening state. An explicit synthetic_fixture:true configuration additionally requires --allow-synthetic-fixture and loopback binding; Docker default has no bypass. The same bypass is the only way to load the qdrant-fixture driver. This separate test mode is not automatic production provisioning.
Drivers may omit compartments for a store owning the local managed namespace; every query still intersects current Guardian grants. An explicit list narrows driver scope. No engine list is exposed in the public descriptor.

## Validation scope
Actual isolated Qdrant1.12.4 and FTS5 produce identical authorized reference sets. Real HTTP FastMCP client passes source search and sees revoked get refused. Signed lifecycle atomic65/1000/10000 synthetic identities keep descriptor bytes constant; measured2.055seconds in one local run, not a latency SLA. Unit CAS/refusal/ETag/continuation/race tests and wrong channel/audience/expired assertion cases pass. Parent core exporter→source and deployed DEV/TST are separate evidence gates.

The Qdrant driver rechecks the shared monotonic deadline after query-vector generation. If that step consumes the budget, no store request starts; otherwise the request timeout uses the remaining budget. This does not interrupt a vector producer that itself ignores its deadline, so production embedding-provider cancellation remains a separate qualification requirement. A vector producer returns None only when it has no vector for the query text (the synthetic fixture map); the driver then answers no candidates without a store request. A producer that cannot answer must raise, which reports store-unavailable.

Search overflow is decided after current Guardian hydration. Drivers request at most one additional candidate (26 at the maximum public limit); only the requested maximum25 authorized results are returned and audited as released. Rejected, missing or unreadable references cannot set the public truncated flag. The flag is true only when an additional readable result was observed, rather than when a raw engine result batch filled its limit.

Public RRF scores use only references that pass current Guardian hydration, followed by a scope recheck before fusion and the existing per-result release check. Rejected, missing or unreadable references are removed from each store ranking before assigning public ranks. Hydrated lookahead retains only bounded snippets and metadata rather than complete CAS documents. Authorized multi-store RRF(k=60) and deterministic reference tie-breaking remain unchanged.

Search candidate hydration shares the driver's monotonic three-second budget. The source checks that budget before a CAS read and after each current-scope check and read, stops further candidates when it expires, discards the late candidate, and reports partial retrieval with the existing deadline reason. Already timely, authorized results remain eligible; overflow requires an additional timely, authorized candidate. Final current-authority checks and the required release audit still run. These checkpoints cannot interrupt an in-progress SQLite/CAS operation or audit append, and do not establish a hard end-to-end latency SLA.

Private CI now declares a digest-pinned Qdrant1.12.4 service and requires its readiness/version before the test suite. RB_TEST_QDRANT selects only the disposable loopback endpoint or the CI service hostname; omission keeps local offline tests explicitly skipped. Conformance compares actual Qdrant and FTS authorized references and filters. A two-store HTTP test covers RRF scores, current-consent revocation, refused fetch, and FTS partial retrieval after a real missing-collection Qdrant error. Each test registers collection cleanup immediately after creation. These synthetic fixed query vectors do not qualify production embedding providers or a real Fabric journal rebuild/restore.

The disposable CI store uses the same one-CPU/256MiB limits and128MiB temporary storage as the local conformance harness. Collection provisioning and cleanup have a separate bounded30-second administrative timeout; actual driver search retains the shared three-second deadline. Collection setup timing is not search latency qualification.

The channel-protected MCP source_explain tool uses the same current Guardian search path and emits only ACL basis, basic RRF parameters, current-grant authority and cited-CAS provenance alongside authorized results. Actual HTTP FastMCP qualification compares result metadata and validated untrusted-fence payloads with native search, checks empty entitlement without hidden references, verifies current-consent revocation and released-ref audit, and retains refused source_get. This is a synthetic source-adapter test, not native RelayHall core deployment acceptance.

A configured source may have zero internal drivers. This permits the accepted zero-entitlement invariant: zero stores, healthy hidden stores and failed hidden stores return the same audited complete-empty response without engine calls. The maximum remains eight drivers. A nonempty attempted entitled set with no successful store still returns unavailable/503; an unserved authorized scope retains its existing complete-empty behavior. No driver inventory is exposed by this allowance.

## Note neighbourhood (notes design v1.2 section 6)
The native source also serves POST /knowledge/notes/neighbourhood: `{protocol_version: 2, assertion, ref, compartment_id, filter, depth?: 1|2, after?}` for a start note the caller may get, answered `{protocol_version: 2, status: "neighbourhood", start: {ref, title, contentKind, category, compartment, references: [{kind: report|task, id, revision}]}, nodes: [{ref, title, contentKind, category, compartment, depth, linked, backlinked}], truncated, after?, retrieval}` with at most 24 nodes, or the get refusal. The rules (scope on every step of the walk, cap after the filter, current-version links only, release through the finalizer, audit as tool get with the released refs) are stated in `src/relaybrain/foundation/postgres/neighbourhood.py`. Titles are not fenced, so two equal answers are equal bytes. A filter that names no category is narrowed to the declared categories (a note of a free, undeclared type is answered as unreadable, since the core refuses a page carrying a category it does not know). Capability mode needs migration `0020_note_neighbourhood` (registered under owner ruling E613; the review record stays in `docs/proposals/0020-note-neighbourhood/`) and `deployment/target-roles/provision-neighbourhood.sql`; on a store without them the route answers 503 there. The core relays the read only to a source whose descriptor declares `knowledgeSource.notes = {protocol_version: 1, neighbourhood: true}`.

## Compartment kind and Project on released items (S0b, design v0.2 section 3 G2/C1)
Contract change, additive (`contracts/selector-v2.schema.json` `$defs.compartment`). Every compartment object a
knowledge answer releases keeps `{id, label}` and also carries:

| field | value | when |
|---|---|---|
| `kind` | `personal`, `project`, `group` or `base` | the compartment's kind in the deployment's catalog is one of these four |
| `project` | the Project's stable id (the core's Project UUID), canonical lower-case UUID | always, and only, when `kind` is `project` |

It applies to every released item: search hits and their `superseded.by` pointer, get answers (native and external
stores, alias answers included once they exist), notes-door nodes (`start`, `links`, `backlinks`, `notes` of
`/knowledge/notes/*`), neighbourhood nodes (`start`, `nodes`), on the native PostgreSQL source and on the legacy
SQLite service alike, and the document status answer (`POST /knowledge/document/status`), which now carries a
top-level `compartment {id, label, kind, project?}` for the document's compartment (the core already reads an optional
`compartment` there and decides a Project-only caller by its placement). Both values come from the deployment's compartment catalog (`rb_authority.compartments`
through the native repository's catalog capability, or the SQLite control's `compartments` table), keyed by the
compartment id the answer already releases; never from a driver, a note or its front matter. A compartment the catalog
does not name, a kind outside the four (for example `repository`), or a Project compartment whose stable id is not a
canonical UUID gets NEITHER field: `kind: "project"` is never sent alone, because the core reads that pair as a
malformed placement and rejects the item for every caller (V-169 B1); with no placement the core sees today's wire
(a Project-only caller is refused, everyone else unaffected). A `kind`/`project` already on the object is replaced or
removed. The schema requires `project` when `kind` is `project`, and refuses `project` without `kind: "project"`, an
upper-case or non-UUID `project`, and any other `kind`. A catalog
read that fails answers unavailable (503) rather than an answer whose compartments cannot be stated.

Why: the core's Project-coverage allow-list (slice S0a) admits an item for a caller covered only through a Project
when `compartment.kind` is `project` and `compartment.project` is one of the Projects that coverage matched, and
refuses everything else, including an item with either field missing. The relay does not decide this: the Guardian,
the scope, the assertions and which items are released are unchanged; the fields only state facts the core needs.
Not annotated, and so refused for a Project-only caller (the design names no wire shape for them): the notes-door list
clusters (`compartment` is an id string or null, counts aggregated over compartments), the own-statistics `byTier`
counts (aggregated over the caller's whole scope), the notes `edges` answer (pairs of refs, no compartment object) and
`/knowledge/documents/resolve` (a live copy's ref, no compartment object). Each would need a new per-compartment shape
agreed with the core first.

Deploy order: the served core before S0a refuses any compartment key other than `id`/`label` on notes answers, so core
S0a must be live (and read back) on an environment before RelayBrain S0b; rollback goes the other way, RelayBrain first.
