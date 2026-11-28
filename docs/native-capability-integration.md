# Combined native and lifecycle capability candidate

Private integration only. Native base and reviewed lifecycle capability history are
combined without conflicts. Migration 5 registers the exact previously reviewed
capability SQL bytes; historical template comments remain provenance, while this
registration is newly proposed. Migrations 1–4 remain byte-identical. Role provisioning
remains separate from schema migration; no role creation in registered SQL.

## Proposed least-privilege split (review required)

| Identity | Exact intended privileges |
|---|---|
| Migration owner | Schema/table ownership, fixed migrations and explicit bootstrap/config; never runtime login |
| Lifecycle capability owner | NOLOGIN; reviewed selected authority table rights and function ownership only |
| Lifecycle verifier login | USAGE rb_authority; EXECUTE apply(jsonb,text,text,integer), deny(), matches_deployment(uuid); no table SELECT/DML |
| Native request/finalizer login | Future narrowly scoped finalization capability plus prefilter read capability; no lifecycle mutation or owner membership |
| Channel sample login | Future bounded append/replay sample capability only; no authority/publication/audit table reads or writes |
| Publication owner | Separately authorized governed publication path; no permission inferred from retrieval roles |

The last three rows are capability requirements, NOT grants installed by this candidate.
Existing final_access and channel_samples use direct SQL and are not yet qualified
under these roles. Do not grant broad UPDATE on deployment or audit chain tables merely
to satisfy SELECT FOR SHARE/UPDATE or invoker triggers.

The native finalizer contract must preserve current primary checks and deployment parent
lock, publication recheck and immutable audit append as one transaction. Any definer
append function accepting arbitrary body/hash is only structural protection: the native
verifier remains trusted for authorized decisions unless the entire final check moves
into that capability. Freeze that boundary before implementation. Channel append binds
session_user to configured deployment/chain, bounds count, preserves sample-id idempotency
and exposes no knowledge; no shared omnipotent credential.

## Future function defaults

defaults.sql globally revokes built-in PUBLIC EXECUTE defaults for the current migration
creator and capability owner. Per-schema-only revocation is insufficient. Existing
functions keep explicit revocations. Other future creator roles require the same explicit
policy before use. Qualification must create a harmless temporary canary function as each
creator, prove runtime/public cannot execute it, then remove it. This is independent of
the current three-function effective EXECUTE whitelist.

## Required combined evidence

Apply migrations 1–5 with exact checksums and separate role provisioning, verify deferred
checkpoint trigger owner and PUBLIC revokes, then replay existing authenticated lifecycle
matrix alongside native source behavior. Lifecycle writes must block/serialize against
finalizer parent lock and vice versa. Prove no role can assume owner, alter mappings, adopt
operator state, or execute future functions by default. Native and channel positive-role
proof is blocked until their exact capabilities and source adapter contract pass review;
owner-run native success cannot close it.

No registry duplicate execution: use registered migration5, never also execute deployment
template capabilities.sql in the same database. No live migration, runtime switch,
main merge, TST acceptance or production deployment is implied.
