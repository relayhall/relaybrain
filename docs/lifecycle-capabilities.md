# Inactive lifecycle mutation capabilities

> Shared-area writer element (card 549cc51f) and owner ruling E438(4). The active sqlite consumer accepts the
> optional top-level `shared_writers` element of the lifecycle snapshot (`docs/governor-contract.md` section 9) and
> keeps it for the Governor. This PostgreSQL line's `lifecycle_apply` checks an exact top-level key set of 13 keys
> (`src/relaybrain/foundation/postgres/sql/0005_lifecycle_capabilities.sql`, `lifecycle_shape`), and the core's
> snapshot carries 14. The relay copies the core's SIGNED snapshot unchanged, so the element cannot be dropped
> before the signature check. Per E438(4) the native store gets only the 13 keys it knows: after `verify_snapshot`
> has verified the WHOLE signed snapshot (signature, strict JSON, every shape rule including `shared_writers`),
> `CapabilityLifecycleConsumer._apply_verified` passes `lifecycle_apply` the projection
> `project_for_apply(payload)`: exactly the keys of `LIFECYCLE_APPLY_KEYS` the payload carries, values unchanged.
> `shared_writers`, and any other top-level element, never reaches SQL and is not stored here; it stays with the
> relay-side consumers. The checkpoint's digest stays the digest of the whole signed snapshot. A key the payload
> lacks is not invented, so a short snapshot is still refused by the exact key-set check. Proof: the pure tests derive
> the 13 keys from 0005's text and check what reaches the SQL call (`tests/test_lifecycle_capabilities.py`); the live
> tests (`tests/test_lifecycle_projection_live.py`) apply a real signed 14-key snapshot as `relaybrain_lifecycle`
> with the deployment left undenied, and a malformed `shared_writers` still denies;
> `scripts/lifecycle_projection_mutation_proof.py` removes the projection (at the call, and in the function) and
> requires the 14-key test red. Storing the element in PostgreSQL would need a ruled forward migration; nothing here
> changes where the Governor reads `shared_writers` (its relay-side lifecycle store).

This review candidate separates the trusted snapshot verifier login from table mutation.
The new adapter preserves the original raw signature verifier, FIFO and session lease;
its database calls are restricted to apply/deny functions. It is not runtime-wired.

The unregistered deployment/lifecycle-capabilities SQL requires migrations 1 and 2.
No migration number or registry change is included: coordinate with the release-fence
migration before integration. Install SQL as separate migration owner, then the fixed
fixture roles artifact; table/login-map ownership remains migration-owned. Set synthetic
login mapping and credentials only in the disposable runner. No host/live role changes.

The verifier login is trusted to submit verified decoded snapshots. A stolen credential
can forge semantically valid snapshots; no database cryptographic verification is claimed.
Functions bind deployment and admission policy to session_user, lock deployment/checkpoint,
preserve operator grants and immutable identities, and refuse unmarked adoption. Runtime
gets exact two EXECUTE grants, no table SELECT/DML or bootstrap. Capability owner is NOLOGIN
and has selected table/column rights. No role membership is granted.

JSONB cannot attest original duplicate keys or primitive spellings; raw verifier remains
mandatory. SQL adds exact key-set checks per level, intentionally stricter than legacy
unknown-field tolerance. Input denial is 23514 where explicitly raised; casts/SQL errors
may have other SQLSTATEs. All apply failures roll back before separate durable denial.
A transient refusal (SQLSTATE 55P03, 57014, 40001 or 40P01) is first retried a bounded number of times inside the
snapshot's own margin, each attempt rolled back before the next (docs/pg-deployment.md, "Transient database
refusals"); one that outlasts them is deferred (not applied, not denied) and delivered again after a backoff, never
a durable denial.

Pending: independent SQL/source review, authenticated role actual-DB matrix, helper/default
PUBLIC/search_path negatives, performance/caps, source wheel packaging and release-fence
integration. Owner-run success is not runtime role qualification. No release acceptance.

## Additive review repairs

A third, narrow EXECUTE capability lifecycle_matches_deployment(uuid) returns only
whether session_user's owner-installed deployment equals the configured lease UUID.
The adapter checks it before session lease acquisition or intake; mismatch stops it.
Owner mapping is immutable during a login lifetime; rotation requires stopping/revoking
that login first. This is not permission for runtime table reads or mapping mutation.

The existing checkpoint trigger function receives SECURITY DEFINER and capability-owner
ownership in the new unregistered template, preserving its historical body, fixed search
path and existing constraint trigger bindings. Its two-table reads at deferred commit
therefore use the nonlogin owner, not runtime. No runtime trigger-function EXECUTE grant
is introduced. Authenticated apply/replay/deny COMMIT and invalid invariant rollback remain
mandatory database evidence; this static repair is not that evidence.

SQL now checks consent owner_id and reader_id as bounded JSON strings before matching.
Direct malformed numeric/boolean/null/object capability inputs still require actual DB
negative tests. No registered migration1/2 bytes or registry changed.
