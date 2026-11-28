"""Inactive capability-only lifecycle adapter; requires separately reviewed SQL installation."""
import json
from .lifecycle import SerialLifecycleConsumer, _transaction, _one
from .protocols import AuthorityUnavailable

# The exact top-level key set rb_authority.lifecycle_apply admits (registered migration 0005, its lifecycle_shape
# check). Owner ruling E438(4): the native store gets only these 13 keys of a verified snapshot; `shared_writers`
# (card 549cc51f) and any other top-level element stay with the relay-side consumers and are not stored here.
LIFECYCLE_APPLY_KEYS = ("schema_version", "iss", "aud", "iat", "exp", "generation", "complete",
                        "source_config_version", "accounts", "projects", "groups", "group_spaces",
                        "personal_consents", "actor_ref")


# CM-2a (migration 0028): rb_authority.lifecycle_apply_v2 also takes the snapshot's optional `repositories` element
# inside its payload argument (it strips the element before lifecycle_apply's key-set check). A base below 0028 does
# not: its lifecycle_apply_v2 would refuse the whole snapshot, so the element is sent only when the database carries
# 0028, recognised by rb_access.codemap_scope (created by 0028; the catalog is readable by every login). Absent, or on
# a base below 0028, the apply call is exactly what it was before.
REPOSITORIES_SUPPORTED_SQL = (
    "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace"
    " WHERE n.nspname='rb_access' AND p.proname='codemap_scope') AS repositories")


def repositories_supported(cursor):
    row = _one(cursor, REPOSITORIES_SUPPORTED_SQL)
    return row is not None and row.get("repositories") is True


def project_for_apply(payload):
    """The part of an ALREADY VERIFIED snapshot that lifecycle_apply receives: the 13 keys it knows, unchanged.

    The signature, the strict JSON decode and every shape rule (shared_writers included) were checked by
    verify_snapshot over the WHOLE signed snapshot before this runs; the token digest stays the digest of that
    signed snapshot. A key the payload lacks is not invented, so lifecycle_apply's exact key-set check still
    refuses a short snapshot; a key it does not know never reaches SQL."""
    return {key: payload[key] for key in LIFECYCLE_APPLY_KEYS if key in payload}


class CapabilityLifecycleConsumer(SerialLifecycleConsumer):
    """Same verifier/FIFO/session lease; mutation identity bound by database session_user."""

    def __enter__(self):
        # Owner-controlled binding is immutable for the lifetime of this login.
        # Refuse before acquiring a caller-derived lease or accepting any input.
        with _transaction(self.connection) as cursor:
            row = _one(cursor,
                "SELECT rb_authority.lifecycle_matches_deployment(%s::uuid) AS matches",
                (self.deployment,))
            if row != {"matches": True} or type(row["matches"]) is not bool:
                self._stopped = True
                raise AuthorityUnavailable("lifecycle deployment binding mismatch")
        return super().__enter__()

    def _apply_verified(self, cursor, payload, digest):
        # receive() calls this only with the payload verify_snapshot returned for the full signed snapshot.
        sw_json = (
            json.dumps(payload["shared_writers"], separators=(",", ":"), allow_nan=False)
            if isinstance(payload, dict) and "shared_writers" in payload
            else None
        )
        repositories = (
            payload["repositories"]
            if isinstance(payload, dict) and "repositories" in payload and repositories_supported(cursor)
            else None
        )
        row = _one(cursor,
            "SELECT generation,replayed FROM rb_authority.lifecycle_apply_v2(%s::jsonb,%s::jsonb,%s,%s,%s)",
            (json.dumps(project_for_apply(payload), separators=(",", ":"), allow_nan=False) if repositories is None
             else json.dumps({**project_for_apply(payload), "repositories": repositories}, separators=(",", ":"), allow_nan=False),
             sw_json, digest, self.config, self.admission.minimum_lifetime))
        if row is None or type(row.get("generation")) is not int or type(row.get("replayed")) is not bool:
            raise AuthorityUnavailable("invalid lifecycle capability result")
        return row

    def _durable_deny(self):
        with _transaction(self.connection) as cursor:
            row = _one(cursor, "SELECT rb_authority.lifecycle_deny() AS denied")
            if row != {"denied": True} or type(row["denied"]) is not bool:
                raise AuthorityUnavailable("durable lifecycle denial unavailable")
