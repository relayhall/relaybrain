#!/usr/bin/env python3
"""Mutation proof for the embedder adapter and the re-embedding of generations (default store N3a).

Needs RB_TEST_PG_DSN pointing at a disposable PostgreSQL 16 + pgvector (the live tests create and drop their own database and
roles there; the server must hold no relaybrain_* role) and a Python that can import psycopg and cryptography. Run from the
repository root:

    RB_TEST_PG_DSN=... python scripts/embedder_mutation_proof.py [--only ID,ID] [--list]

First the unmutated modules (tests/test_embedder.py, tests/test_reembedding.py, tests/test_reembedding_live.py) must be green
with no test skipped (control). Then each mutant removes ONE guard from the source (a mutant may be several textual edits only
where the guard is stated twice), the modules run once, the mutant must be red on every test named for it, and the file is
restored byte-for-byte (sha256 checked) before the next mutant, in a finally block. Exit 0 only when the control is green,
every mutant is red on its named tests, every anchor was found exactly once, every mutant compiled and every file is back to
its original bytes. Tests that went red besides the named ones are reported ("also_red"), not hidden.

The fingerprint mutants (I1..I11) each drop ONE identity field from the digest `provider_config.fingerprint` takes, in turn.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "src" / "relaybrain" / "foundation"
MODULES = ("tests.test_embedder", "tests.test_reembedding", "tests.test_reembedding_live")
E, U, L = "test_embedder.", "test_reembedding.", "test_reembedding_live."

IDENTITY = ("provider_id", "adapter_version", "endpoint_identity", "model_id", "model_revision", "dimensions", "metric",
            "tokenizer", "tokenizer_version", "normalization", "input_template_version")
FP_TABLE = "FingerprintFields.test_the_fingerprint_changes_on_every_identity_field"


def mutants():
    out = []
    emb = "embedder.py"
    out += [
        ("E1", emb, [("        if digest != ref.config_digest or identity != ref.fingerprint:\n            raise ProviderNotRegistered(ref.fingerprint)\n",
                      "        if False:\n            raise ProviderNotRegistered(ref.fingerprint)\n")],
         "registry: the stored row must be its own digest and fingerprint", [E + "NoCallWithoutARegisteredProvider.test_a_row_that_is_not_its_own_digest_is_refused"]),
        ("E2", emb, [("        except LookupError:\n            raise ProviderNotRegistered('0' * 64) from None\n", "        except LookupError:\n            raise\n")],
         "registry: an unknown digest is ProviderNotRegistered", [E + "NoCallWithoutARegisteredProvider.test_an_unregistered_digest_is_refused_before_any_socket"]),
        ("E3", emb, [("        except Invalid:\n            raise ProviderNotRegistered(ref.fingerprint) from None\n", "        except Invalid:\n            raise\n")],
         "registry: a stored row that does not validate (a http endpoint) is not a registration",
         [E + "NoCallWithoutARegisteredProvider.test_an_invalid_stored_row_is_refused", E + "HttpsOnly.test_a_plain_http_server_is_never_contacted"]),
        ("E4", emb, [("config['adapter_version'] != ADAPTER_VERSION or config['input_template_version'] != templates.version:",
                      "config['adapter_version'] != ADAPTER_VERSION:")],
         "template: the registered template version must be the given templates'", [E + "FingerprintFields.test_a_registered_row_whose_template_is_not_the_given_one_is_refused"]),
        ("E5", emb, [("        egress.decide(config, 'probe' if probe_only else 'embed')\n        return cls(", "        return cls(")],
         "egress: decided when the adapter is built", [E + "NoCallWithoutARegisteredProvider.test_disabled_egress_or_activation_refuses_before_any_socket",
                                                       E + "Probe.test_a_disabled_egress_policy_refuses_the_probe_too"]),
        ("E6", emb, [("http.client.HTTPSConnection(self._host, self._port, timeout=timeout, context=self._context)",
                      "http.client.HTTPConnection(self._host, self._port, timeout=timeout)")],
         "https only: the client speaks TLS", [E + "HttpsOnly.test_an_https_endpoint_answered_in_plain_http_is_refused_and_sends_no_credential",
                                                E + "NoCallWithoutARegisteredProvider.test_every_public_path_to_a_socket_is_behind_the_registry"]),
        ("E7", emb, [("        if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:\n            raise ValueError('a verifying TLS context is required')\n", "")],
         "tls: a context that does not verify is refused", [E + "HttpsOnly.test_a_context_that_does_not_verify_is_refused"]),
        ("E8", emb, [("        if 300 <= status < 400:\n            raise RedirectRefused(self.fingerprint)\n", "")],
         "egress: a redirect is refused, never followed", [E + "HttpsOnly.test_a_redirect_is_refused_and_never_followed"]),
        ("E9", emb, [("class TlsRefused(EmbedderError):\n    reason = 'tls-refused'\n", "class TlsRefused(EmbedderError):\n    reason = 'tls-refused'\n    retryable = True\n")],
         "retry: a certificate refusal is never retried", [E + "HttpsOnly.test_a_certificate_from_an_untrusted_authority_is_refused_and_not_retried"]),
        ("E10", emb, [("        attempts = 1 + self._config['retry_budget']\n", "        attempts = 2 + self._config['retry_budget']\n")],
         "retry: the budget is a ceiling", [E + "Retry.test_the_budget_is_a_ceiling"]),
        ("E11", emb, [("class ProviderAuthRefused(EmbedderError):\n    reason = 'provider-auth-refused'\n", "class ProviderAuthRefused(EmbedderError):\n    reason = 'provider-auth-refused'\n    retryable = True\n")],
         "retry: only the retryable classes are retried", [E + "Retry.test_non_retryable_classes_are_sent_once"]),
        ("E12", emb, [("        if status != 200:\n            raise ProviderRejected(self.fingerprint)\n",
                       "        if status != 200:\n            raise ProviderRejected(self.fingerprint) from ValueError(payload.decode('latin-1'))\n")],
         "errors: no provider body reaches an exception", [E + "FailureClasses.test_status_classes"]),
        ("E13", emb, [("        except Exception:\n            token = None          # nothing of the resolver's failure is kept: it may name or quote the secret\n",
                       "        except Exception as error:\n            raise CredentialUnavailable(self.fingerprint) from error\n")],
         "errors: no credential text reaches an exception", [E + "FailureClasses.test_the_resolver_failing_or_returning_rubbish"]),
        ("E14", emb, [("            if len(values) != self.dimensions:\n                raise _Reject(DimensionMismatch)\n", "")],
         "dimension: the answer is checked against the configuration", [E + "FailureClasses.test_wrong_dimension_and_zero_vector",
                                                                          L + "ReembeddingLive.test_the_providers_dimension_is_checked_and_a_wrong_answer_writes_nothing"]),
        ("E15", emb, [("                    vector = _l2(vector)\n", "                    vector = vector\n")],
         "normaliser: l2 is applied as configured", [E + "WireAndTemplates.test_l2_normalisation_and_none"]),
        ("E16", emb, [("    if not norm > 0.0 or not math.isfinite(norm):\n        raise ValueError('zero norm')\n", "")],
         "normaliser: a zero vector is a named error", [E + "FailureClasses.test_wrong_dimension_and_zero_vector"]),
        ("E17", emb, [("        if acknowledged != disclosure:\n            raise ProbeNotAcknowledged(self.fingerprint)\n", "")],
         "R-e: a probe needs the exact disclosure", [E + "Probe.test_a_probe_needs_the_exact_disclosure"]),
        ("E18", emb, [("json.dumps({'document': self.document, 'query': self.query, 'template_schema': 1}", "json.dumps({'document': '', 'query': self.query, 'template_schema': 1}")],
         "fingerprint: the document template is in the version", [E + "FingerprintFields.test_the_template_text_is_in_the_fingerprint"]),
        ("E19", emb, [("return _PLACEHOLDER.sub(lambda m: values[m.group(1)], template)", "return template.replace('{text}', text).replace('{title}', title)")],
         "templates: inserted text is never expanded again", [E + "WireAndTemplates.test_a_placeholder_in_the_input_is_not_expanded_again"]),
        ("E20", emb, [("        batches = [rendered[i:i + size] for i in range(0, len(rendered), size)]\n", "        batches = [rendered]\n")],
         "batches: batch_size bounds a request", [E + "WireAndTemplates.test_batches_concurrency_and_out_of_order_answers"]),
        ("E21", emb, [("min(RETRY_AFTER_CAP_SECONDS, failure.retry_after)", "failure.retry_after")],
         "retry: Retry-After is capped", [E + "Retry.test_retry_after_is_honoured_up_to_a_cap"]),
        ("E22", emb, [("'Authorization': 'Bearer ' + token", "'Authorization': 'Bearer x'")],
         "credential: the resolved secret is the bearer", [E + "WireAndTemplates.test_wire_form_order_and_bearer", E + "Retry.test_the_credential_is_resolved_again_for_each_call"]),
        ("E23", emb, [("        if key is not Embedder._KEY:\n", "        if False:\n")],
         "F11: no constructor takes a configuration", [E + "NoCallWithoutARegisteredProvider.test_there_is_no_constructor_for_a_configuration"]),
        ("E24", emb, [("        if (type(token) is not str or not 1 <= len(token) <= TOKEN_BYTES_MAX or not token.isascii()\n                or not token.isprintable() or any(c.isspace() for c in token)):\n",
                       "        if (type(token) is not str or not 1 <= len(token) <= TOKEN_BYTES_MAX or not token.isascii()\n                ):\n")],
         "credential: a secret with whitespace or control characters cannot become a header", [E + "FailureClasses.test_the_resolver_failing_or_returning_rubbish"]),
        ("E25", emb, [("        for text in texts:\n            if type(text) is not str or not 1 <= len(text) <= INPUT_CHARS_MAX:\n                raise InputRefused(self.fingerprint)\n", "")],
         "input: only non-empty text is sent", [E + "WireAndTemplates.test_input_refusals_send_nothing"]),
        ("E26", emb, [("retry_budget: int = 2, egress_policy: str, activation: str) -> dict:", "retry_budget: int = 2, egress_policy: str = 'explicit-approved', activation: str = 'fixture') -> dict:")],
         "R-e: egress and activation are the owner's decisions, never a helper's default", [E + "FingerprintFields.test_building_a_configuration_never_decides_egress_or_activation_for_the_owner"]),
    ]
    for i, field in enumerate(IDENTITY, 1):
        out.append(("I%d" % i, "provider_config.py", [("{k:c[k] for k in IDENTITY}", "{k:c[k] for k in IDENTITY if k!='%s'}" % field)],
                    "fingerprint: %s is an identity field" % field, [E + FP_TABLE]))
    re_ = "postgres/reembedding.py"
    out += [
        ("R1", re_, [("    if act.acknowledged != disclosure:\n", "    if False:\n")],
         "R-e: the operator saw exactly this provider's destination and cost", [L + "ReembeddingLive.test_begin_refuses_everything_that_is_not_an_operator_act_and_creates_nothing"]),
        ("R2", re_, [("    if type(act) is not OperatorAct or type(act.operator) is not str", "    if type(act.operator) is not str")],
         "R-e: only an OperatorAct begins a generation", [L + "ReembeddingLive.test_begin_refuses_everything_that_is_not_an_operator_act_and_creates_nothing"]),
        ("R3", re_, [("    if tx.execute(OPEN_OTHERS_SQL, (deployment_id, spec_id)).fetchone() is not None:\n        raise ReembeddingBusy('another generation is being built')\n", "")],
         "one generation is built at a time", [L + "ReembeddingLive.test_begin_is_idempotent_and_one_generation_is_built_at_a_time"]),
        ("R4", re_, [("    disclosure = egress.probe_disclosure(config)\n", "    disclosure = ProbeDisclosure(config['endpoint_identity'], True, True)\n")],
         "R-e: a provider whose egress is disabled cannot be begun", [L + "ReembeddingLive.test_begin_refuses_a_provider_whose_egress_is_disabled_and_an_unregistered_one"]),
        ("R5", re_, [("    rows = tx.execute(WRITE_TARGETS_SQL", "    _stray = generations.create\n    rows = tx.execute(WRITE_TARGETS_SQL")],
         "R-e: begin is the only caller of generations.create", [U + "Discipline.test_generations_create_has_one_caller_in_the_source_tree"]),
        ("R6", re_, [("        if row['locked'] is not True:\n            raise CatchUpBusy('another catch-up holds this generation')\n", "")],
         "fence: one catch-up per generation", [L + "ReembeddingLive.test_a_second_catch_up_is_refused_before_it_reads_any_work",
                                                 L + "ReembeddingLive.test_two_concurrent_runs_embed_each_input_once"]),
        ("R7", re_, [("            if target['status'] not in STAGES_OPEN:\n                raise GenerationNotOpen(target['status'])\n            source = self._source(tx)\n", "            source = self._source(tx)\n"),
                     ("            if target['status'] not in STAGES_OPEN:\n                raise GenerationNotOpen(target['status'])\n            embedder = Embedder.for_registered(", "            embedder = Embedder.for_registered(")],
         "R-e: only a generation being built is embedded into (stated in the seed and in the batch)", [L + "ReembeddingLive.test_a_generation_that_is_not_being_built_is_never_embedded_into"]),
        ("R8", re_, [("            \" AND NOT EXISTS (SELECT 1 FROM rb_model.projections p WHERE p.deployment_id=k.deployment_id\"\n            \" AND p.generation_id=k.generation_id AND p.revision_id=k.revision_id AND p.ordinal=k.ordinal)\"\n            \" ORDER BY",
                      "            \" AND NOT EXISTS (SELECT 1 FROM rb_model.projections p WHERE false AND p.deployment_id=k.deployment_id\"\n            \" AND p.generation_id=k.generation_id AND p.revision_id=k.revision_id AND p.ordinal=k.ordinal)\"\n            \" ORDER BY")],
         "resume: the work left is the anti-join, not a counter", [L + "ReembeddingLive.test_progress_is_counted_from_the_tables"]),
        ("R9", re_, [(" ORDER BY k.revision_id, k.ordinal LIMIT %(n)s\")", " ORDER BY k.revision_id, k.ordinal\")")],
         "bounded batches", [L + "ReembeddingLive.test_progress_is_counted_from_the_tables", U + "Discipline.test_every_statement_is_a_read_or_a_conditional_insert"]),
        ("R10", re_, [("        if item.text is None:\n            unavailable += 1\n            continue\n", "")],
         "content the reader withholds is not projected", [L + "ReembeddingLive.test_withheld_content_is_never_sent_and_keeps_the_flip_refused"]),
        ("R11", re_, [("            if item.text is not None and item.chunk.content_hash not in known:\n", "            if item.chunk.content_hash not in known:\n")],
         "content the reader withholds is never sent to the provider", [L + "ReembeddingLive.test_withheld_content_is_never_sent_and_keeps_the_flip_refused"]),
        ("R12", re_, [("        if artifact is not None:\n", "        if False:\n")],
         "F11: an existing artifact is projected without a provider vector", [L + "ReembeddingLive.test_unchanged_vectors_cost_no_provider_call"]),
        ("R13", re_, [("        known = self._tx(lambda tx: {item.chunk.content_hash for item in items if item.text is not None and\n", "        known = self._tx(lambda tx: set() and {item.chunk.content_hash for item in items if item.text is not None and\n")],
         "F11: unchanged vectors cost no provider call", [L + "ReembeddingLive.test_unchanged_vectors_cost_no_provider_call"]),
        ("R14", re_, [("            if (origin['parser_spec'], origin['chunker_spec']) != (target['parser_spec'], target['chunker_spec']):\n                raise RechunkRequired('parser or chunker differs from the active generation')\n", "")],
         "chunks are copied only for an unchanged chunker", [L + "ReembeddingLive.test_a_different_chunker_cannot_be_seeded"]),
        ("R15", re_, [("\" AND h.publication_version=r.publication_version AND h.content_sha256=r.content_sha256\")", "\"\")")],
         "only current revisions are caught up", [L + "ReembeddingLive.test_catch_up_projects_every_current_chunk_once_in_bounded_batches",
                                                  U + "Discipline.test_current_revisions_are_the_verifiers_definition"]),
        ("R16", re_, [("            if not state.complete:\n                raise CoverageIncomplete('the target does not cover the active generation', state.unprojected, state.unseeded)\n", "")],
         "flip: coverage", [L + "ReembeddingLive.test_the_flip_needs_coverage_and_the_index_and_a_current_epoch", L + "ReembeddingLive.test_withheld_content_is_never_sent_and_keeps_the_flip_refused"]),
        ("R17", re_, [("            if tx.execute(INDEX_SQL, (name,)).fetchone()['present'] is not True:\n                raise IndexMissing(name)\n", "")],
         "flip: the generation's index exists", [L + "ReembeddingLive.test_the_flip_needs_coverage_and_the_index_and_a_current_epoch"]),
        ("G1", "postgres/generations.py", [("    if previous is not None:\n        _move(tx, deployment_id, previous, 'active', 'retired')\n", "")],
         "flip: the previous head retires in the same step (one active generation)", [L + "ReembeddingLive.test_the_flip_is_one_step_for_concurrent_readers",
                                                                                      L + "ReembeddingLive.test_the_flip_needs_coverage_and_the_index_and_a_current_epoch"]),
        ("R18", re_, [("prepared = generations.prepare_rollback(tx, self.deployment_id, target_generation, expected_epoch, claim,", "prepared = generations.prepare_rollback(tx, self.deployment_id, target_generation, expected_epoch, 0,")],
         "rollback: the claim is the current publication version", [L + "ReembeddingLive.test_rollback_is_wired_to_the_verifier"]),
        ("R19", re_, [("            return generations.activate_rollback(tx, self.deployment_id, prepared.id, expected_epoch)\n", "            return GenerationHead(self.deployment_id, target_generation, expected_epoch)\n")],
         "rollback: the pointer moves only through the verifier", [L + "ReembeddingLive.test_rollback_is_wired_to_the_verifier"]),
        ("R20", re_, [("g.status IN ('building','validating')", "g.status IN ('building','validating','retired')")],
         "dual-write: a retired generation is not a write target", [U + "Discipline.test_the_write_gate_is_the_chunk_staging_gate"]),
        ("R21", re_, [("            if vector_checksum(list(vector)) != artifact.vector_blob_hash:\n                raise BlobIntegrity('stored vector differs from its artifact')\n", "")],
         "reuse: a stored vector must be its artifact", [L + "ReembeddingLive.test_a_vector_blob_that_is_not_its_artifact_is_not_projected"]),
        ("R22", re_, [("            if embedder.fingerprint != target['embedding_fingerprint'] or embedder.dimensions != int(target['dimensions']):\n                raise GenerationNotOpen('the registered provider is not the generation\\'s')\n", "")],
         "the provider is the generation's own", [L + "ReembeddingLive.test_a_provider_that_is_not_the_generations_is_refused_before_any_work"]),
        ("R23", re_, [("'/'.join((LOCK_NAMESPACE, _uuid(deployment_id, 'deployment_id'),\n                                      _uuid(generation_id, 'generation_id')))",
                       "'/'.join((LOCK_NAMESPACE, _uuid(deployment_id, 'deployment_id')))")],
         "lock: keyed by deployment and generation", [U + "LockKey.test_the_key_is_a_signed_64_bit_digest_of_the_deployment_and_generation"]),
        ("R24", re_, [("        if hashlib.sha256(payload).hexdigest() != digest:\n            raise BlobIntegrity('payload differs from its digest')\n", "")],
         "blobs: a payload is its digest", [U + "Blobs.test_a_payload_that_is_not_its_digest_is_refused_and_leaves_nothing"]),
        ("R25", re_, [("        payload = self._path(digest).read_bytes()\n        if hashlib.sha256(payload).hexdigest() != digest:\n            raise BlobIntegrity('stored blob differs from its digest')\n", "        payload = self._path(digest).read_bytes()\n")],
         "blobs: a stored file is served only if it is its digest", [U + "Blobs.test_a_torn_or_replaced_file_is_not_served"]),
        ("R26", re_, [("    if count != dimensions or len(payload) != 8 + 4 * count:\n", "    if False:\n")],
         "decoder: length and dimension are checked", [U + "Decoder.test_rbv1_round_trip_and_refusals"]),
        # the head lock (the flip against the write transactions; docs/embedder-adapter.md "Locking order")
        ("R27", re_, [("    tx.execute(HEAD_SHARE_SQL, (deployment_id,)).fetchone()\n", "")],
         "head lock: write_targets takes the pointer row FOR SHARE",
         [L + "ReembeddingLive.test_a_flip_cannot_commit_while_a_write_transaction_that_read_the_targets_is_open",
          L + "ReembeddingLive.test_write_targets_waits_for_a_flip_in_flight_and_names_what_it_committed"]),
        ("R28", re_, [("    tx.execute(HEAD_SHARE_SQL, (deployment_id,)).fetchone()\n", ""),
                      ("h.deployment_id=%s))\"", "h.deployment_id=%s FOR SHARE))\"")],
         "head lock: the targets are read by a statement after the lock, not by the locking one",
         [L + "ReembeddingLive.test_write_targets_waits_for_a_flip_in_flight_and_names_what_it_committed"]),
        ("R29", re_, [("row = tx.execute(HEAD_SQL + ' FOR UPDATE', (self.deployment_id,)).fetchone()",
                       "row = tx.execute(HEAD_SQL, (self.deployment_id,)).fetchone()")],
         "head lock: the flip locks the pointer row before its coverage check",
         [L + "ReembeddingLive.test_a_flip_cannot_commit_while_a_write_transaction_that_read_the_targets_is_open"]),
        # the head lock enforced at the write (the N3a review's probe P1): project takes only its own transaction's targets
        ("R30", re_, [("    if type(targets) is not WriteTargets:\n        raise TargetsNotHeld('a write projects only under the write targets of its own transaction')\n",
                       "    if targets is None:\n        return generation\n")],
         "enforced head lock: a write without its transaction's targets is refused",
         [L + "ReembeddingLive.test_a_write_that_read_its_targets_in_an_earlier_transaction_never_lands_only_in_a_retired_generation"]),
        ("R31", re_, [("    if str(tx.execute(XACT_SQL, ()).fetchone()['xact']) != targets.xact:\n", "    if False:\n")],
         "enforced head lock: targets read in another transaction are refused",
         [L + "ReembeddingLive.test_targets_read_in_another_transaction_are_refused"]),
        ("R34", re_, [("    tx.execute(HEAD_SHARE_SQL, (targets.deployment_id,)).fetchone()        # re-lock in the current (sub)transaction\n"
                       "    now = WriteTargets(targets.deployment_id, _read_targets(tx, targets.deployment_id), targets.xact)\n",
                       "    now = targets\n")],
         "enforced head lock: project locks the pointer again and reads the targets under that lock (review B1)",
         [L + "ReembeddingLive.test_a_lock_released_by_rollback_to_savepoint_carries_no_targets",
          L + "ReembeddingLive.test_a_hand_built_token_without_the_lock_is_refused",
          L + "ReembeddingLive.test_the_re_lock_alone_holds_a_flip_after_a_savepoint_rollback"]),
        ("MB", re_, [("            for digest in getattr(error, 'relaybrain_created_blobs', ()):\n", "            for digest in ():\n")],
         "catch-up: a failed batch discards the vector blobs it wrote (E558 review 2)",
         [L + "ReembeddingLive.test_a_failed_catch_up_batch_discards_the_vector_blobs_it_wrote"]),
        ("MC", re_, [("        if tx.execute(BLOB_COMMITTED_SQL, (digest,)).fetchone() is not None:\n            return False\n", "")],
         "blob discard: a committed blob is never discarded",
         [L + "ReembeddingLive.test_blob_discard_keeps_a_committed_blob_and_removes_an_uncommitted_one"]),
        ("R32", re_, [("    held = now.get(getattr(generation, 'id', None))\n", "    held = now.get(getattr(generation, 'id', None)) or generation\n")],
         "enforced head lock: a generation the targets do not name is refused",
         [L + "ReembeddingLive.test_a_generation_that_is_not_a_write_target_of_this_transaction_is_refused"]),
        ("R33", re_, [("held.metric, held.provider_config_id) != ", "held.metric, held.provider_config_id) is None and ")],
         "enforced head lock: a named target with another identity is refused",
         [L + "ReembeddingLive.test_a_generation_that_is_not_a_write_target_of_this_transaction_is_refused"]),
    ]
    return out


RESULT = re.compile(r"^(?:FAIL|ERROR): (\w+) \(([\w.]+)\)", re.M)


def run_modules():
    """(exit code, the dotted names 'module.Class.method' of the failing tests, skipped count, stderr)."""
    env = dict(os.environ, PYTHONPATH=os.pathsep.join((str(ROOT / "src"), str(ROOT / "tests"))))
    proc = subprocess.run([sys.executable, "-m", "unittest", "-v", *MODULES], cwd=ROOT, env=env, capture_output=True, text=True, timeout=1800)
    red = set()
    for name, where in RESULT.findall(proc.stderr):
        dotted = where if where.endswith("." + name) else where + "." + name
        red.add(dotted[len("tests."):] if dotted.startswith("tests.") else dotted)
    skipped = len(re.findall(r"\.\.\. skipped", proc.stderr))
    return proc.returncode, red, skipped, proc.stderr


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--only")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()
    allm = mutants()
    if args.list:
        for m in allm:
            print(m[0], m[1], m[3])
        return 0
    if not os.environ.get("RB_TEST_PG_DSN"):
        print("RB_TEST_PG_DSN is not set: refusing (the live tests would skip and prove nothing)")
        return 2
    chosen = [m for m in allm if not args.only or m[0] in args.only.split(",")]
    report = {"control": None, "mutants": []}
    code, red, skipped, log = run_modules()
    report["control"] = {"exit": code, "red": sorted(red), "skipped": skipped}
    if code != 0 or red or skipped:
        print(log[-4000:])
        print(json.dumps(report, indent=1))
        print("CONTROL NOT GREEN (or a test skipped): refusing to run mutants")
        return 1
    passed = True
    for mid, fname, edits, guard, expected in chosen:
        path = PKG / fname
        original = path.read_bytes()
        before = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        entry = {"id": mid, "file": fname, "guard": guard, "edits": len(edits)}
        if any(text.count(old) != 1 for old, _ in edits):
            entry["error"] = "anchor not found exactly once"
            report["mutants"].append(entry)
            passed = False
            continue
        mutated = text
        for old, new in edits:
            mutated = mutated.replace(old, new)
        try:
            path.write_bytes(mutated.encode("utf-8"))
            compiled = subprocess.run([sys.executable, "-c", "import ast,sys; ast.parse(open(sys.argv[1], encoding='utf-8').read())", str(path)],
                                      capture_output=True).returncode == 0
            code, red, skipped, log = run_modules()
        finally:
            path.write_bytes(original)
        restored = hashlib.sha256(path.read_bytes()).hexdigest() == before
        missing = [t for t in expected if t not in red]
        also = sorted(red - set(expected))
        ok = compiled and code != 0 and not missing and restored
        if mid.startswith("I"):                      # the table test names the field that failed
            field = IDENTITY[int(mid[1:]) - 1]
            ok = ok and ("field='%s'" % field) in log
        passed &= ok
        entry.update({"compiles": compiled, "exit": code, "red": len(red), "expected_red_missing": missing, "also_red": also,
                      "restored_sha256": before if restored else "MISMATCH", "verdict": "red" if ok else "NOT RED"})
        report["mutants"].append(entry)
        print(json.dumps(entry), flush=True)
    print(json.dumps({"control": report["control"], "mutants": len(report["mutants"]),
                      "red": sum(1 for m in report["mutants"] if m.get("verdict") == "red")}, indent=1))
    print("MUTATION PROOF " + ("PASSED" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
