# Inactive PostgreSQL native source candidate

Scope: reviewed native proposal v2 e5d92bb215b7813ac2c19c4e048fc0d52895e40262efaba0a4aa42e6e221e2f8 and independent scope review1410d5. Runtime.build is unchanged. No DEV/TST or production activation.

Adds shared pure Guardian verifier extraction with exact legacy effect parity; separate version1 bounded PG audience/claim projection; a single private request owner with shared denial append; current publication/CAS preparation and protocol-v2 get/search; exact immutable ASGI response; fixed bounded driver dispatch; separate channel aggregation migration4. Historical migrations1/2/3 are unchanged. Source MCP remains absent in isolated PostgreSQL app; legacy app is unchanged.

PostgreSQL continuation contentHash is checked by finalizer only after current scope/publication eligibility. It is not classified from stale hydration. Cancellation while finalizer or confirmation runs suppresses delivery and cannot initiate a second event. Send failure after start/body attempt never produces another response.

Channel sampling has one immutable in-flight snapshot plus a separate bounded counter for arrivals after snapshot. Successful custody clears only that snapshot. Unknown commit reuses identical sample ID/count. Both counters saturate at bigint bounds; unflushed samples can be lost on process crash, so this is operational preauthentication aggregation, not durable per-request logging. try_checkout must be nonblocking and already supply an idle connection; source detects a late checkout but cannot make an arbitrary caller-supplied blocking function nonblocking. Actual checkout/SQL timing qualification remains required.

No new package dependency. Filter hash implements only the accepted normalized JCS subset: fixed ASCII keys, integer2 and Unicode-scalar string arrays, preserving normalized array order. It is not a general JSON canonicalizer.

Private Source construction requires explicit same Guardian, configured deployment/segment, connection provider, ChannelSamples sink, CAS, drivers, clock bounds and monitor. It does not construct pools, read secrets/config, initialize schema, start lifecycle delivery or create privileged SQL APIs. SQL and owner-fixture connection use still require exact independent source review and separately reviewed actual-PG harness before execution. Dedicated role templates from the other branch remain unregistered; their future integration must use migration5 or later.

Tests cover preserved crypto observations, PG admission, actual private CAS/response preparation, ASGI exact bytes, send failure, worker/confirmation cancellation, bounded oversize capture, unknown channel acknowledgment and snapshot retention. They are pure/fake-database adapter tests; they do not certify SQL migration4, real PostgreSQL HTTP integration, channel checkout latency, deployment clock discipline or runtime roles. Those are next isolated harness gates. Existing actual final-access DB evidence remains valid for its prior committed source and is not relabeled as this candidate's proof.

Graphify excludes SQL without tree_sitter_sql. Direct SQL review and actual isolated execution remain necessary.

## Reviewed-source repair amendment (S1/S2)

Root authorized S1/S2 repair after independent source review 76814835c8b8a8c588bdac24c06a42e927971be989822c9255749f0a497163b5. A request holds one of four admission reservations through worker, confirmation and terminal ASGI response. Cancellation marks the reservation terminal; an already-running worker or confirmation retains the slot until its finally block completes. Queued work cannot start after terminal cancellation. Response termination releases admission exactly once. Tests hold all four confirmations, verify forty excess requests never dispatch, and verify cancellation cannot reopen admission while confirmations remain in flight; blocked response sends retain admission until terminal cancellation.

N1 clarification: channel sample INSERT preserves its integrity foreign key to chain_heads. PostgreSQL may acquire an implicit KEY SHARE row lock to validate that foreign key. There is no explicit chain-head SELECT FOR UPDATE/SHARE, no decision sequence allocation and no chain append in the sample sink. This is a narrow locking-contract amendment, not a claim of zero chain-head locking. The existing 25 ms lock timeout and 100 ms statement timeout remain unchanged. A separately reviewed native database harness must measure actual contention with a conflicting parent lock and verify fail-bounded retention/retry. No such SQL execution is claimed here.

The canonical filter version now requires exact integer 2 (float 2.0 refused); Unicode scalar/control-byte vectors remain normalization-preserving. The first repair test run exposed an incomplete confirmation replacement and an incorrectly escaped golden fixture; both failures were corrected before the frozen candidate.
