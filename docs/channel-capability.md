# Inactive channel sample capability
Migration6 adds owner-managed session_user deployment/chain binding and one fixed
store_channel_sample function. The existing store_sample adapter retains readiness,
timeouts, transaction and acknowledgement checks, using one parameterized call.
No runtime constructs a connection or activates a channel role. Fixture role SQL
creates a NOLOGIN narrow definer owner and EXECUTE-only login; no direct authority,
publication or access-decision privilege. Migration/table owner remains separate.
Unknown commits retain original sample identity through existing ChannelSamples.
Actual role/idempotency/default canary qualification remains pending independent review.
