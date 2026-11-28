"""Model generations, the active-generation pointer and rollback preparation (S1, F:21, F:35, F:43, F:77, F:135; contract :19, :55, :57).

A generation is an immutable complete specification (F:35) bound to a persisted provider
configuration of rb_provider.configs: its embedding fingerprint, dimensions and metric are checked
against the PERSISTED row, and a caller whose expectation disagrees is refused before any write.
The pointer (rb_model.generation_heads, F:43) names exactly one generation per deployment; every
pointer write is an expected-epoch conditional UPDATE, so a stale caller matches zero rows and loses.

Rollback is one-way (contract :57): the only thing a rollback can ever point at is a retained,
compatible generation already persisted in this database. No external store and no reverse path of
any kind exists in this module. prepare_rollback records the caller's reconciliation claim as an
UNVERIFIED preparation. F:77's "reconciled with current tombstones/ACLs" is verified by the database:
activate_rollback calls rb_model.verify_rollback (migration 0015, docs/rollback-verifier.md) in its own
transaction, which checks the preparation against the current pointer, tombstones, erasures and
publication state, journals the verification and is the only writer of reconciled=true; the pointer
change follows only if the persisted preparation then reads reconciled=true, and the database refuses a
retired -> active move in any transaction that did not journal a verification of it. This module never
writes that column.

Every statement runs inside a caller-supplied FreshPrimaryTransaction; nothing here connects,
commits, closes, retries, opens files, reads a clock or touches the network (D2). Timestamps and
ages come from the database clock.
"""
import uuid
from . import provider_registry
from .protocols import (FreshPrimaryTransaction, GenerationConflict, GenerationHead, GenerationRef,
                        GenerationStatusRefused, IncompatibleGeneration, ReconciliationUnverified,
                        RollbackPreparation, RollbackRefused)

STATUSES = ('building', 'validating', 'ready', 'active', 'retired', 'failed')
METRICS = ('cosine', 'dot', 'euclidean')
SPEC_FIELDS = ('id', 'parser_spec', 'chunker_spec', 'provider_config_id', 'embedding_fingerprint', 'dimensions', 'metric')
COLUMNS = ('deployment_id', 'id', 'parser_spec', 'chunker_spec', 'provider_config_id', 'embedding_fingerprint',
           'dimensions', 'metric', 'status')
SPEC_TEXT_MAX = 256
EPOCH_MAX = 9223372036854775807
# Mirrors rb_model.status_edge_guard in 0011 verbatim; a test compares the two wholesale.
STATUS_EDGES = frozenset({
    ('building', 'validating'), ('validating', 'ready'), ('ready', 'active'), ('active', 'retired'), ('retired', 'active'),
    ('building', 'failed'), ('validating', 'failed'), ('ready', 'failed'), ('active', 'failed'), ('retired', 'failed'),
})
# Edges that move with the pointer: advance refuses them so a generation's status and the head cannot disagree.
POINTER_EDGES = frozenset({('ready', 'active'), ('active', 'retired'), ('retired', 'active')})

# The persisted configuration's identity fields the generation must agree with (fingerprint comes from provider_registry.get).
CONFIG_SQL = ("SELECT (config->>'dimensions')::integer AS dimensions, config->>'metric' AS metric"
              " FROM rb_provider.configs WHERE deployment_id=%s AND config_digest=%s")
# Conditional write: a second create of the same (deployment_id, id) inserts nothing and returns no row.
CREATE_SQL = ("INSERT INTO rb_model.processing_generations(" + ",".join(COLUMNS[:-1]) + ") VALUES(%s,%s,%s,%s,%s,%s,%s,%s)"
              " ON CONFLICT (deployment_id, id) DO NOTHING RETURNING id")
# age_seconds is computed by the database clock; the retention window is compared against it, never against a Python clock.
GENERATION_SQL = ("SELECT " + ",".join(COLUMNS) + ", EXTRACT(EPOCH FROM clock_timestamp()-created_at) AS age_seconds"
                  " FROM rb_model.processing_generations WHERE deployment_id=%s AND id=%s")
# Expected-status conditional write; zero rows means the stored status was not the expected one.
ADVANCE_SQL = ("UPDATE rb_model.processing_generations SET status=%s WHERE deployment_id=%s AND id=%s AND status=%s"
               " RETURNING " + ",".join(COLUMNS))
HEAD_SQL = ("SELECT h.generation_id, h.publication_epoch, g.status, g.dimensions, g.metric FROM rb_model.generation_heads h"
            " JOIN rb_model.processing_generations g ON g.deployment_id=h.deployment_id AND g.id=h.generation_id"
            " WHERE h.deployment_id=%s")
# First activation: the pointer row is created once; a concurrent first activation inserts nothing.
HEAD_INSERT_SQL = ("INSERT INTO rb_model.generation_heads(deployment_id,generation_id,publication_epoch) VALUES(%s,%s,1)"
                   " ON CONFLICT (deployment_id) DO NOTHING RETURNING publication_epoch")
# Atomic pointer replacement (F:43): the expected epoch is the guard; a stale caller matches zero rows.
HEAD_REPLACE_SQL = ("UPDATE rb_model.generation_heads SET generation_id=%s, publication_epoch=publication_epoch+1"
                    " WHERE deployment_id=%s AND publication_epoch=%s RETURNING publication_epoch")
# The preparation never binds the verification flag: it takes the database default (false) and 0011 forbids true.
PREPARE_SQL = ("INSERT INTO rb_model.rollback_preparations(deployment_id,id,generation_id,from_generation_id,expected_epoch,"
               "reconciled_through_publication_version) VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT (deployment_id, id) DO NOTHING RETURNING id")
PREPARATION_SQL = ("SELECT id, generation_id, from_generation_id, expected_epoch, reconciled_through_publication_version, reconciled"
                   " FROM rb_model.rollback_preparations WHERE deployment_id=%s AND id=%s")
# The database verifier (0015): refuses with an error naming the failed check, or journals and marks the preparation.
VERIFY_SQL = "SELECT rb_model.verify_rollback(%s,%s) AS verification"

def _uuid(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise ValueError(what + ' shape')
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise ValueError(what + ' shape') from None

def _hex64(value: object, what: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
        raise ValueError(what + ' shape')
    return value

def _int(value: object, lo: int, hi: int, what: str) -> int:
    if type(value) is not int or not lo <= value <= hi:
        raise ValueError(what + ' shape')
    return value

def _spec_text(value: object, what: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= SPEC_TEXT_MAX or not value.isprintable() or value != value.strip():
        raise ValueError(what + ' shape')
    return value

def _spec(spec: object) -> dict:
    if not isinstance(spec, dict) or set(spec) != set(SPEC_FIELDS):
        raise ValueError('generation spec shape')
    if spec['metric'] not in METRICS:
        raise ValueError('metric shape')
    return {'id': _uuid(spec['id'], 'id'), 'parser_spec': _spec_text(spec['parser_spec'], 'parser_spec'),
            'chunker_spec': _spec_text(spec['chunker_spec'], 'chunker_spec'),
            'provider_config_id': _hex64(spec['provider_config_id'], 'provider_config_id'),
            'embedding_fingerprint': _hex64(spec['embedding_fingerprint'], 'embedding_fingerprint'),
            'dimensions': _int(spec['dimensions'], 1, 65536, 'dimensions'), 'metric': spec['metric']}

def _ref(row: dict, created: bool) -> GenerationRef:
    return GenerationRef(str(row['deployment_id']), str(row['id']), str(row['provider_config_id']),
                         str(row['embedding_fingerprint']), int(row['dimensions']), str(row['metric']), str(row['status']), created)

def _generation(tx: FreshPrimaryTransaction, deployment_id: str, generation_id: str) -> dict:
    row = tx.execute(GENERATION_SQL, (deployment_id, generation_id)).fetchone()
    if row is None:
        raise LookupError('generation not found')
    return dict(row)

def _move(tx: FreshPrimaryTransaction, deployment_id: str, generation_id: str, from_status: str, to_status: str) -> dict:
    """Pointer-bound status edge, emitted only next to a generation_heads write; the expected status is the guard."""
    row = tx.execute(ADVANCE_SQL, (to_status, deployment_id, generation_id, from_status)).fetchone()
    if row is None:
        raise GenerationConflict('generation not in expected status ' + from_status)
    return dict(row)

def create(tx: FreshPrimaryTransaction, deployment_id: str, spec: dict) -> GenerationRef:
    """Persist an immutable generation once per (deployment_id, id); identical repeats are accepted, differing rows refused.

    The embedding fingerprint bound is the PERSISTED configuration's (provider_registry.get); the
    caller's embedding_fingerprint, dimensions and metric are expectations that must agree with the
    persisted row or the generation is refused with IncompatibleGeneration before any write (F:35, F:77).
    """
    deployment_id = _uuid(deployment_id, 'deployment_id')
    spec = _spec(spec)
    config = provider_registry.get(tx, deployment_id, spec['provider_config_id'])
    if config.fingerprint != spec['embedding_fingerprint']:
        raise IncompatibleGeneration('embedding_fingerprint differs from the persisted configuration')
    persisted = tx.execute(CONFIG_SQL, (deployment_id, spec['provider_config_id'])).fetchone()
    if persisted is None:
        raise LookupError('provider configuration not found')
    if int(persisted['dimensions']) != spec['dimensions'] or str(persisted['metric']) != spec['metric']:
        raise IncompatibleGeneration('dimensions or metric differ from the persisted configuration')
    params = (deployment_id, spec['id'], spec['parser_spec'], spec['chunker_spec'], spec['provider_config_id'],
              config.fingerprint, spec['dimensions'], spec['metric'])
    if tx.execute(CREATE_SQL, params).fetchone() is not None:
        return GenerationRef(deployment_id, spec['id'], spec['provider_config_id'], config.fingerprint,
                             spec['dimensions'], spec['metric'], 'building', True)
    existing = tx.execute(GENERATION_SQL, (deployment_id, spec['id'])).fetchone()
    if existing is None:
        raise GenerationConflict('generation not visible')
    stored = dict(existing)
    offered = {**spec, 'embedding_fingerprint': config.fingerprint}
    for column in SPEC_FIELDS:
        value = int(stored[column]) if column == 'dimensions' else str(stored[column])
        if value != offered[column]:
            raise GenerationConflict('generation already persisted with different ' + column)
    return _ref(stored, False)

def advance(tx: FreshPrimaryTransaction, deployment_id: str, generation_id: str, from_status: str, to_status: str) -> GenerationRef:
    """Move status along one allowlisted, non-pointer edge with an expected-status conditional write."""
    deployment_id = _uuid(deployment_id, 'deployment_id')
    generation_id = _uuid(generation_id, 'generation_id')
    edge = (from_status, to_status)
    if from_status not in STATUSES or to_status not in STATUSES or edge not in STATUS_EDGES:
        raise GenerationStatusRefused('status edge not allowed: ' + repr(edge))
    if edge in POINTER_EDGES:
        raise GenerationStatusRefused('pointer-bound edge; use activate or activate_rollback: ' + repr(edge))
    return _ref(_move(tx, deployment_id, generation_id, from_status, to_status), False)

def activate(tx: FreshPrimaryTransaction, deployment_id: str, generation_id: str, expected_epoch: int) -> GenerationHead:
    """Atomic pointer replacement to a ready generation (F:43, F:77 status gate only).

    expected_epoch 0 means "no head exists yet" and creates the pointer once; otherwise the single
    UPDATE carries the expected epoch and zero rows raises GenerationConflict (the stale caller
    loses; nothing is overwritten). Equivalence/security/quality thresholds (F:77) are S3 material
    and are not evaluated here.
    """
    deployment_id = _uuid(deployment_id, 'deployment_id')
    generation_id = _uuid(generation_id, 'generation_id')
    expected_epoch = _int(expected_epoch, 0, EPOCH_MAX, 'expected_epoch')
    target = _generation(tx, deployment_id, generation_id)
    if str(target['status']) != 'ready':
        raise GenerationStatusRefused('activation requires status ready, found ' + str(target['status']))
    previous = None
    if expected_epoch == 0:
        row = tx.execute(HEAD_INSERT_SQL, (deployment_id, generation_id)).fetchone()
        if row is None:
            raise GenerationConflict('a generation head already exists; pass its publication_epoch')
    else:
        current = tx.execute(HEAD_SQL, (deployment_id,)).fetchone()
        if current is None:
            raise GenerationConflict('no generation head exists; pass expected_epoch 0')
        previous = str(current['generation_id'])
        if previous == generation_id:
            raise GenerationConflict('generation is already the head')
        row = tx.execute(HEAD_REPLACE_SQL, (generation_id, deployment_id, expected_epoch)).fetchone()
        if row is None:
            raise GenerationConflict('stale publication epoch; the pointer was not changed')
    _move(tx, deployment_id, generation_id, 'ready', 'active')
    if previous is not None:
        _move(tx, deployment_id, previous, 'active', 'retired')
    return GenerationHead(deployment_id, generation_id, int(row['publication_epoch']))

def prepare_rollback(tx: FreshPrimaryTransaction, deployment_id: str, generation_id: str, expected_epoch: int,
                     reconciled_through_publication_version: int, retention_window: float) -> RollbackPreparation:
    """Record a rollback intent to a retired, in-window, compatible generation; the pointer is NOT changed.

    The evaluable F:77 conjuncts (retained, compatible: dimensions and metric equal to the active
    generation's; F:135 window as a caller-supplied bound in seconds against the database-computed
    age) are checked here. The tombstone/ACL conjunct is NOT: reconciled_through_publication_version
    is the caller's claim, recorded with reconciled=false, and never treated as verification.
    """
    deployment_id = _uuid(deployment_id, 'deployment_id')
    generation_id = _uuid(generation_id, 'generation_id')
    expected_epoch = _int(expected_epoch, 1, EPOCH_MAX, 'expected_epoch')
    reconciled_through_publication_version = _int(reconciled_through_publication_version, 0, EPOCH_MAX,
                                                  'reconciled_through_publication_version')
    if type(retention_window) not in (int, float) or not 0 < retention_window <= EPOCH_MAX:
        raise ValueError('retention_window shape')
    target = _generation(tx, deployment_id, generation_id)
    if str(target['status']) != 'retired':
        raise RollbackRefused('rollback target must be a retired, retained generation, found ' + str(target['status']))
    if float(target['age_seconds']) > retention_window:
        raise RollbackRefused('rollback target is outside the retention window')
    current = tx.execute(HEAD_SQL, (deployment_id,)).fetchone()
    if current is None:
        raise RollbackRefused('no active generation to roll back from')
    if int(current['publication_epoch']) != expected_epoch:
        raise RollbackRefused('stale publication epoch')
    if int(current['dimensions']) != int(target['dimensions']) or str(current['metric']) != str(target['metric']):
        raise RollbackRefused('incompatible generation: dimensions or metric differ from the active generation')
    from_generation = str(current['generation_id'])
    preparation_id = str(uuid.uuid5(uuid.NAMESPACE_URL, ':'.join((
        'relaybrain', 'rb_model.rollback_preparations', deployment_id, generation_id, from_generation,
        str(expected_epoch), str(reconciled_through_publication_version)))))
    params = (deployment_id, preparation_id, generation_id, from_generation, expected_epoch, reconciled_through_publication_version)
    if tx.execute(PREPARE_SQL, params).fetchone() is not None:
        return RollbackPreparation(deployment_id, preparation_id, generation_id, from_generation, expected_epoch,
                                   reconciled_through_publication_version, False)
    existing = tx.execute(PREPARATION_SQL, (deployment_id, preparation_id)).fetchone()
    if existing is None:
        raise GenerationConflict('rollback preparation not visible')
    stored = dict(existing)
    if (str(stored['generation_id']), str(stored['from_generation_id']), int(stored['expected_epoch']),
            int(stored['reconciled_through_publication_version'])) != params[2:]:
        raise GenerationConflict('rollback preparation already persisted with different columns')
    return RollbackPreparation(deployment_id, preparation_id, generation_id, from_generation, expected_epoch,
                               reconciled_through_publication_version, stored['reconciled'] is True)

def activate_rollback(tx: FreshPrimaryTransaction, deployment_id: str, preparation_id: str, expected_epoch: int) -> GenerationHead:
    """Verify the preparation in the database, then move the pointer ONLY if it then reads reconciled=true.

    The verifier (rb_model.verify_rollback, migration 0015) runs in this transaction under row locks on
    the preparation and the pointer; it raises, and nothing is written, unless every check holds
    (docs/rollback-verifier.md). It is the only writer of reconciled=true (0015 replaced 0011's CHECK
    with guards), and the database refuses the retired -> active move in a transaction that did not
    journal a verification, so the verification and the pointer change are one atomic step (contract
    :57, F:77).
    """
    deployment_id = _uuid(deployment_id, 'deployment_id')
    preparation_id = _uuid(preparation_id, 'preparation_id')
    expected_epoch = _int(expected_epoch, 1, EPOCH_MAX, 'expected_epoch')
    preparation = tx.execute(PREPARATION_SQL, (deployment_id, preparation_id)).fetchone()
    if preparation is None:
        raise LookupError('rollback preparation not found')
    if int(preparation['expected_epoch']) != expected_epoch:
        raise RollbackRefused('preparation was made against a different publication epoch')
    if tx.execute(VERIFY_SQL, (deployment_id, preparation_id)).fetchone() is None:
        raise ReconciliationUnverified('the database verifier returned nothing; the pointer was not changed')
    preparation = tx.execute(PREPARATION_SQL, (deployment_id, preparation_id)).fetchone()
    if preparation is None or preparation['reconciled'] is not True:
        raise ReconciliationUnverified('tombstone/ACL reconciliation is not verified for this preparation; the pointer was not changed')
    generation_id = str(preparation['generation_id'])
    from_generation = str(preparation['from_generation_id'])
    target = _generation(tx, deployment_id, generation_id)
    if str(target['status']) != 'retired':
        raise RollbackRefused('rollback target is no longer retired')
    row = tx.execute(HEAD_REPLACE_SQL, (generation_id, deployment_id, expected_epoch)).fetchone()
    if row is None:
        raise GenerationConflict('stale publication epoch; the pointer was not changed')
    _move(tx, deployment_id, generation_id, 'retired', 'active')
    _move(tx, deployment_id, from_generation, 'active', 'retired')
    return GenerationHead(deployment_id, generation_id, int(row['publication_epoch']))

def head(tx: FreshPrimaryTransaction, deployment_id: str) -> GenerationHead:
    """The deployment's one active query generation (F:43); LookupError when none has been activated."""
    deployment_id = _uuid(deployment_id, 'deployment_id')
    row = tx.execute(HEAD_SQL, (deployment_id,)).fetchone()
    if row is None:
        raise LookupError('no generation head')
    return GenerationHead(deployment_id, str(row['generation_id']), int(row['publication_epoch']))
