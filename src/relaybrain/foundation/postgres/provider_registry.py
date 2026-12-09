"""Persisted provider configurations by reference (S1, F:21, F:54, F:75, F:77; contract :19).

A row is a validated configuration under a deployment scope. The secret column holds the
`secret-ref:` reference string exactly as validated upstream; this module never resolves, reads or
returns a secret value (F:13, F:75, D2). Every statement runs inside a caller-supplied
FreshPrimaryTransaction; nothing here connects, commits, rolls back, closes, retries, opens files
or touches the network. Timestamps come from the database default (clock_timestamp()).

Identity is derived, never re-implemented: `fingerprint` is imported from provider_config, and
`config_digest` is sha256 over the canonical JSON of the WHOLE validated dict (so rotating a secret
reference or changing an operational field yields a new digest and the same fingerprint, F:77).
"""
import hashlib
import json
import uuid
from ..provider_config import FIELDS, fingerprint, validate, validate_kind
from .protocols import FreshPrimaryTransaction, ProviderConfigConflict, ProviderConfigRef

COLUMNS = ('deployment_id', 'config_digest', 'fingerprint', 'schema_version', 'secret_ref',
           'egress_policy', 'activation', 'config')
ACTIVE_LIMIT_MAX = 100

# Conditional write: a second register of the same digest inserts nothing and returns no row.
REGISTER_SQL = (
    "INSERT INTO rb_provider.configs(" + ",".join(COLUMNS) + ") "
    "VALUES(%s,%s,%s,%s,%s,%s,%s,%s::jsonb) "
    "ON CONFLICT (deployment_id, config_digest) DO NOTHING RETURNING config_digest"
)
# Kind-tagged conditional write (migration 0030, ATT-B5 / E1259): embedding | asr | ocr.
REGISTER_KIND_SQL = (
    "INSERT INTO rb_provider.configs(" + ",".join(COLUMNS) + ",kind) "
    "VALUES(%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s) "
    "ON CONFLICT (deployment_id, config_digest) DO NOTHING RETURNING config_digest"
)
# Re-read after a conflict or on get: the stored columns must equal the offered configuration.
EXISTING_SQL = (
    "SELECT " + ",".join(COLUMNS) + " FROM rb_provider.configs"
    " WHERE deployment_id=%s AND config_digest=%s"
)
# Bounded reuse lookup (F:77): every non-disabled configuration carrying this embedding identity.
ACTIVE_SQL = (
    "SELECT " + ",".join(COLUMNS) + " FROM rb_provider.configs"
    " WHERE deployment_id=%s AND fingerprint=%s AND activation<>'disabled'"
    " ORDER BY created_at DESC, config_digest LIMIT %s"
)
BY_KIND_SQL = (
    "SELECT " + ",".join(COLUMNS) + ",kind FROM rb_provider.configs"
    " WHERE deployment_id=%s AND kind=%s"
    " ORDER BY created_at DESC, config_digest LIMIT %s"
)

def canonical_json(config: dict) -> str:
    """Canonical text of a validated configuration; the digest input and the stored jsonb value."""
    return json.dumps(config, sort_keys=True, separators=(',', ':'), ensure_ascii=True)

def config_digest(config: dict) -> str:
    """sha256 over the canonical JSON of the whole validated dict (validate raises Invalid first)."""
    return hashlib.sha256(canonical_json(validate(config)).encode('ascii')).hexdigest()

def _deployment_id(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError('deployment_id shape')
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise ValueError('deployment_id shape') from None

def _digest(value: object) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
        raise ValueError('digest shape')
    return value

def _stored_config(value: object) -> dict:
    if isinstance(value, str):
        value = json.loads(value)
    if not isinstance(value, dict) or set(value) != FIELDS:
        raise ProviderConfigConflict('stored configuration shape')
    return value

def _ref(row: dict, created: bool) -> ProviderConfigRef:
    return ProviderConfigRef(str(row['deployment_id']), str(row['config_digest']), str(row['fingerprint']),
                             str(row['secret_ref']), str(row['egress_policy']), str(row['activation']), created)

def register(tx: FreshPrimaryTransaction, deployment_id: str, config: dict, *, kind: str = 'embedding') -> ProviderConfigRef:
    """Persist config once per (deployment_id, config_digest); identical repeats are accepted, differing rows refused.

    validate runs before any statement (unknown fields and inline secrets are rejected upstream).
    Emits INSERT ... ON CONFLICT (deployment_id, config_digest) DO NOTHING; when no row comes back the
    stored row is re-read and every stored column compared. A difference raises
    ProviderConfigConflict without touching the existing row.
    """
    deployment_id = _deployment_id(deployment_id)
    kind = validate_kind(kind)
    config = validate(config)
    digest = config_digest(config)
    identity = fingerprint(config)
    params = (deployment_id, digest, identity, config['schema_version'], config['secret_ref'],
              config['egress_policy'], config['activation'], canonical_json(config))
    if kind == 'embedding':
        cursor = tx.execute(REGISTER_SQL, params)
    else:
        cursor = tx.execute(REGISTER_KIND_SQL, params + (kind,))
    if cursor.fetchone() is not None:
        return ProviderConfigRef(deployment_id, digest, identity, config['secret_ref'],
                                 config['egress_policy'], config['activation'], True)
    existing = tx.execute(EXISTING_SQL, (deployment_id, digest)).fetchone()
    if existing is None:
        raise ProviderConfigConflict('configuration not visible')
    stored = dict(existing)
    same = (str(stored['fingerprint']) == identity
            and stored['schema_version'] == config['schema_version']
            and stored['secret_ref'] == config['secret_ref']
            and stored['egress_policy'] == config['egress_policy']
            and stored['activation'] == config['activation']
            and _stored_config(stored['config']) == config)
    if not same:
        raise ProviderConfigConflict('digest already persisted with different stored columns')
    return ProviderConfigRef(deployment_id, digest, identity, config['secret_ref'],
                             config['egress_policy'], config['activation'], False)

def get(tx: FreshPrimaryTransaction, deployment_id: str, digest: str) -> ProviderConfigRef:
    """Return the persisted reference; secret_ref is the stored reference string, never a resolved value."""
    deployment_id = _deployment_id(deployment_id)
    digest = _digest(digest)
    row = tx.execute(EXISTING_SQL, (deployment_id, digest)).fetchone()
    if row is None:
        raise LookupError('provider configuration not found')
    return _ref(dict(row), False)

def active_for_fingerprint(tx: FreshPrimaryTransaction, deployment_id: str, identity: str,
                           limit: int = ACTIVE_LIMIT_MAX) -> tuple[ProviderConfigRef, ...]:
    """Bounded lookup of non-disabled configurations sharing one embedding identity (F:77 reuse key)."""
    deployment_id = _deployment_id(deployment_id)
    identity = _digest(identity)
    if type(limit) is not int or not 1 <= limit <= ACTIVE_LIMIT_MAX:
        raise ValueError('limit shape')
    cursor = tx.execute(ACTIVE_SQL, (deployment_id, identity, limit))
    refs = []
    while True:
        row = cursor.fetchone()
        if row is None:
            break
        refs.append(_ref(dict(row), False))
    return tuple(refs)


def list_by_kind(tx: FreshPrimaryTransaction, deployment_id: str, kind: str,
                 limit: int = ACTIVE_LIMIT_MAX) -> tuple[tuple[ProviderConfigRef, str], ...]:
    """Bounded lookup of registered provider configurations of a given kind ('embedding' | 'asr' | 'ocr')."""
    deployment_id = _deployment_id(deployment_id)
    kind = validate_kind(kind)
    if type(limit) is not int or not 1 <= limit <= ACTIVE_LIMIT_MAX:
        raise ValueError('limit shape')
    cursor = tx.execute(BY_KIND_SQL, (deployment_id, kind, limit))
    out = []
    while True:
        row = cursor.fetchone()
        if row is None:
            break
        mapped = row if isinstance(row, dict) else dict(zip(COLUMNS + ('kind',), row))
        out.append((_ref(mapped, False), str(mapped['kind'])))
    return tuple(out)
