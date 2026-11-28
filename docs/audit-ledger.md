# Satellite access audit

New ledger events carry ts as integer Unix microseconds. It is clamped above the previous event timestamp to preserve strict sequence ordering during wall-clock rollback. The existing seq and previous/digest hash chain remain authoritative ordering and integrity fields. Historical event bodies are never rewritten or assigned invented timestamps.

Access schema version 2 records a fresh decision_id, fixed tool and reason_code, allow/deny, verified subject/jti/issuer/audience/act when available, query SHA-256, authorized returned/fetched references, container-mapped ACL basis, and mapping/ACL epochs. principal_class is null because the integrated assertion does not attest a class; no delegated act chain is inferred. Claims from rejected assertions and channel failures remain absent. Denied references, raw queries, request bodies, credentials, JWTs and exception messages are not recorded.

Epoch keys mapping_version and acl_version are added to state with an initial baseline of 1 when an old database opens. No existing rows or hash-chain bytes change. Binding and verified lifecycle reconciliation advance the mapping epoch; grant/ensure/revoke/deactivation and lifecycle reconciliation or denial advance the ACL epoch. Successful Guardian authorization captures its decision epochs; observed_* fields record epochs at audit append. These epoch counters do not replace current authorization checks.

Standalone audit writes obtain a SQLite immediate transaction, so concurrent appenders cannot fork the hash chain. An audit append failure prevents the operation from returning content; it is not silently converted to an unaudited allow. The ledger remains a private operator database and has no new public audit-read endpoint.

An empty authorized scope, or a nonempty authorized scope with no entitled configured driver, returns an audited complete-empty answer without engine calls. A nonempty attempted entitled driver set with no successful driver remains audited unavailable/503. The five outer core coverage outcomes are unchanged.

## Pre-authentication denial budget
Channel denials use one global aggregation budget per Guardian process, with no
attacker-controlled peer keys. At most one durable sample is attempted per 60
monotonic seconds; suppressed denials touch no SQLite connection. Each sample
records the saturated count since the last successful sample. The first denial
is sampled immediately. Pending counts are bounded at 2^63-1 and are volatile:
a restart or idle process exit may lose unsampled counts. This is aggregated
pre-authentication telemetry, not an individually durable record for every packet.
Persisted samples retain the existing timestamp and hash chain.

The sample uses a zero SQLite busy timeout. If the ledger is locked or unavailable,
channel denial still returns 401 and its bounded pending count is retained for the
next attempt. Authorized content still requires its individual durable audit;
this exception never permits content or bypasses assertion/current-ACL validation.
The budget limits write rate, not lifetime retention of authenticated audit history.

HTTP channel comparison uses the original header bytes against UTF-8 encoded
configured secret. Successful get has no query hash; explain records its own tool
name through validation, authorization, hydration and final audit.

Required content/request audit storage failures (SQLite or filesystem errors) raise AuditUnavailable after the existing bounded storage attempt, without recursively trying to audit the failure. Native HTTP returns a generic unavailable/503 with no content; MCP receives a tool error and no content. Releasing a contended ledger lock permits a later request to succeed normally. Pre-authentication channel refusal sampling keeps its existing bounded, nonblocking aggregation and 401 behavior.
