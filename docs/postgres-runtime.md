# Inactive PostgreSQL API construction candidate

Base b42ea16d411630c2a7a982038f3a83da76ce4039; branch codex/postgres-runtime.
Consumes reviewed singleton contract 46efda40839003b22bfd0d364e276d87080f7c1badc0cc91553f6c036c4ab636.
This candidate constructs actual psycopg pools and the existing native source.
It is not an entrypoint or an activation qualification. runtime.py is unchanged.
No SQL, role grants, schema registration, production data or deployment changes.

## Resource ownership

Every API replica owns eight content connections and two channel connections.
The channel pool is warmed once; its two connections remain checked out until
shutdown. Request sampling only takes a nonblocking local lock and a free
connection on context entry, never a pool/socket operation. Creating or discarding
a context before entry owns no connection. Entry after shutdown refuses. Exhaustion drops that sampling attempt
while the existing bounded channel sink retains its pending counters. Broken
connections cause failed samples; automatic reconnect is deliberately not
performed on the request path. A supervised restart is required until an
independently reviewed background replacement owner exists.

Startup has a shared positive deadline (maximum 30 seconds); pool warmup and
pinned acquisition consume its remaining time. Content checkout is bounded at
two seconds and four pool waiters; the native source independently retains its
four content reservations. These are configured bounds, not measured latency
guarantees. DNS/socket behavior still needs actual platform qualification.

The separate deployment lifecycle singleton owns exactly one persistent lease.
API replication never starts additional consumers; API close never terminates
that process. Budget is replicas*(8+2+1 clock-association connection)+1
singleton+1 migration+8 operational reserve: 21 at one replica and 32 at two
(the association connection is the supervisor's dedicated primary-inspection
connection, docs/pg-deployment.md). No HA/follower claim.

Server shutdown must first stop admission and drain ASGI requests, including
confirmation work retained after cancellation. Constructed.close invalidates
clock readiness, waits for the source driver executor and then closes pools.
A borrowed channel prevents disposal; close can be retried after it returns.
No bounded shutdown completion is claimed for hung workers. Process termination
is the final supervisor action; it must not recycle in-use connections into
another running instance. This constructor does not own the ASGI server.

## Trusted clock contract proposed for review

DisciplineMonitor is an evidence consumer, NOT the missing collector. Public
requests and JSON config must never populate it. It begins unavailable. The
constructor is inactive until both collectors and their trust path are reviewed.

A host collector must measure synchronization state and a conservative absolute
UTC error bound from the actual host discipline mechanism. A primary collector
must provide the same evidence for the actual writable database host, over a
trusted authenticated path bound to that primary incarnation. A SQL wall-clock
round trip alone does not establish absolute UTC error. Managed databases with
no qualified discipline evidence remain unavailable; no constant bound may be
substituted.

Each observation binds host boot or primary incarnation, synchronization state,
a monotonic capture time in the API process domain, a strict validity deadline,
absolute error in nanoseconds and worst-case drift ppm. The collector must
conservatively include acquisition/translation uncertainty and evidence age.
The consumer adds ceil(age*drift_ppm/1e6) and requires the total to fit the
separately accepted verifier or primary ClockBounds budget. Bounds are not
evidence. Missing, stale, future, unsynchronized, identity-mismatched or excessive
uncertainty evidence refuses readiness. Rejected updates atomically clear prior evidence. Process restart discards all evidence.
Clock step, suspension, primary failover and collector trust loss require
immediate invalidation, before any replacement observation is published.
Collectors must invalidate on failed acquisition; retaining last evidence until
its short deadline is not a substitute for noticing a known synchronization loss.

This does not change the accepted database commit authority point or logical
release semantics. It makes no physical network-delivery or real-time scheduler
claim and introduces no source expiry grace.

## Construction and outstanding readiness gates

build_native composes existing Guardian, ChannelSamples, PostgreSQL lexical
driver and native Source. It accepts trusted in-process keys and credentials;
secret-file resolution/TLS deployment validation stays in the existing
packaging/integration work, with no inline-secret config introduced here.
CAS and category configuration pass through the accepted native implementation.
The lexical-only owner-fixture constructor is not advertised as a complete
hybrid or production runtime.

The existing native health endpoint currently tests the clock monitor only.
Therefore it is NOT deployment readiness, and must not be routed as such.
The integrating builder must compose fresh primary/role qualification, registered
schema and lexical projection readiness, a current initialized unexpired
lifecycle checkpoint, configured source/segment bindings and healthy CAS with
clock evidence. The current capability integration lane owns exact role and SQL
seams; this candidate does not invent an approval callback or role name.
There is no ready:true setting, SQLite fallback or automatic schema application.

Before activation: exact source review; real psycopg pool startup/timeout/drain
harness under isolated TLS PostgreSQL; capability adapter merge and source
review; trusted clock collector implementation/review and loss-of-discipline
tests; singleton startup/expiry/readiness integration; recoverable DEV candidate
and full Fabric recovery gate before TST. Pure constructor tests are not those
qualification results.

## Packaging status (codex/runtime-supervision, on a4909c8)

Now packaged, inactive by default, unit-tested with fakes only:

- `relaybrain.foundation.postgres.supervision` — the split-producer supervisor
  ported from the isolated harness (probe.py 159-207, 299-330) that feeds
  DisciplineMonitor from HostCollector and local_primary and invalidates on
  failure, identity change, pause and stop.
- `relaybrain.runtime_pg_service` (`relaybrain-pg-source`) — the API entrypoint:
  private path-only JSON config, secret files, Pools, login identity checks,
  pinned primary incarnation, supervisor, build_native(capability_mode=True),
  the readiness conjunction before serving (a transient "not yet", such as
  the deployment row held by a lifecycle apply, re-checked within
  ready_wait; docs/pg-deployment.md F-DEV46-1), legacy-identical uvicorn call,
  documented shutdown order.
- `relaybrain.runtime_pg_lifecycle` (`relaybrain-pg-lifecycle`) — the lifecycle
  singleton: one consumer, one lease, startup plus cadence delivery, stop on
  denial, expiry or signal.
- `relaybrain.foundation.postgres.deployment_config` — schema and refusals.
- `deployment/target-roles/` — idempotent provisioning, login binding and the
  canary qualification, none executed.

See docs/pg-deployment.md for the schema, procedure and open gates. Still
unqualified: any execution against PostgreSQL, the real helper and primary
association under these entrypoints, singleton timing, DEV, Fabric recovery,
TST. The gates listed above under "Before activation" remain open except that
the collector implementation, the singleton/readiness composition and the
role split now exist as reviewable code and SQL. runtime.py is unchanged.
