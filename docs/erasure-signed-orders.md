# Running a core-signed erasure order (NM D-4)

A note's erasure is decided in RelayHall core: the note's owner approves a `knowledge.note_erase` request, and the
decision signs an **order**. The core never calls RelayBrain for it. A person on the RelayBrain host puts the order in a
file `<request-id>.json` (mode 0600, `{"signed_order": "<compact JWS>"}`) in the configured `order_dir` and runs

    relaybrain erasure run --order <request-id> --config <erasure config>

as the erasure login and the table owner (docs/erasure.md section 2). Before it opens any database connection the executor verifies
the order (`security.verify_erasure_order`):

- header: `alg` EdDSA, `typ` `rh-knowledge-erasure-order+jwt` (an order never passes as a read or write assertion,
  and neither assertion passes as an order), `kid` one of the pinned key ids;
- the Ed25519 signature over the bytes received (nothing is re-serialised);
- `iss` and `aud` equal the config's `issuer` and `audience`; exactly the claims `iss`, `act` (`relayhall-core`),
  `aud`, `rid` (the request id, a lower-case UUID, which must be the `--order` id), `src` (equal to `aud`), `rsh` (the
  sha256 of the note ref, 64 lower-case hex), `iat`, `nbf` (`iat - 10`), `exp` and `jti` (18 random bytes,
  base64url);
- the lifetime: `0 < exp - iat <= 7 days`; an order before `nbf` (10 s leeway) is refused.

An order past `exp` (10 s leeway) is refused unless the erasure journal already holds its `rid`: a run that began
before expiry resumes after it, and a finished one returns its stored receipt. That check reads the journal and runs
no step. A journalled `rid` for another ref is refused. Replay needs no other ledger: `rid` is a signed claim and
`rb_erasure.requests` holds one request per `rid`.

Refusals are printed as `{"ok": false, "refused": <code>}` with exit code 2, and nothing is written. The verification
codes are a closed list: `order unsigned`, `order type`, `order key unknown`, `order signature`, `order issuer`,
`order audience`, `order claims`, `order source mismatch`, `order not yet valid`, `order expired`.

After verification the executor can still refuse with these exact strings (same output form, exit code 2):

- `order request_id mismatch`: the signed `rid` is not the request id given to `--order`;
- `order ref_sha256 does not match ref`: the signed `rsh` is not the sha256 of the note ref found;
- `order ref_sha256 does not match existing request`: the erasure journal already holds this `rid` for another ref;
- `erasure needs a tombstoned head: retire the live note first`: the note is still live; retire it, then run the order.

The erasure config must carry `issuer`, `audience`, `public_key_files` (key id to PEM file) and `guardian_config`
(the path of the same deployment's API config). The paths inside `public_key_files`, in both this config and the
Guardian config, are opened by the CLI itself, so each must resolve in the filesystem namespace the CLI runs in (for
example inside its container), which may differ from the Guardian's. The executor refuses to start unless the deployment id, issuer,
audience and pinned keys (the same key ids holding the same public keys) equal that Guardian config's
`deployment.id`, `deployment.issuer`, `deployment.audience` and `public_key_files`. There is no `source` setting:
the order's audience binds the source.

Key custody. Rotation stays publish-new, retire-old. A replaced key id stays pinned (in both sets) for 7 days and
10 seconds after it stops signing, so every order it signed still verifies until it has expired; the core's JWKS drops
a retired key at once, and these pinned files govern the erasure verifier. If a signing key leaks, remove its key id
from both pinned sets: every order it signed is then refused `order key unknown`, and an approved but unrun request is
filed and decided again.

The output is the receipt envelope: `request_id`, `source`, `ref_sha256`, `order_kid`, `order_jti`, `receipt_id`,
`receipt_sha256` (sha256 of the canonical database receipt; a digest, not a signature), the receipt, and
`additional_residuals: ["governor_proposal_titles"]`: every title the note had is still held in the Governor's write
proposal records (`rb_governor.proposals`), which are never deleted. That residual is stated beside the receipt;
the database receipt and its digest are unchanged. `--receipt-out` writes the same envelope to a 0600 file.

The signature is a check on the ordinary path, not a replacement for login custody: whoever holds the erasure and
table-owner logins can still call the erasure functions below this command.

## Proofs

- `tests/test_erasure.py` (pure, signed orders): every verification refusal by its code, before any
  database connection (a spy on the connect), including a header alg of `none` or `HS256` (refused on the header, before
  the signature check, which itself allows only EdDSA); an expired order refused after the journal read alone, and resumed
  when its `rid` is journalled; a replay returning the same receipt; no cross-type confusion with the Guardian's
  read and write verifiers; key rotation within the pin window and refusal once a key is unpinned; the config's
  required trust settings and their match with the Guardian config; the envelope's `order_kid`, `order_jti` and
  residual.
- `scripts/erasure_order_mutation_proof.py` (pure, no database): 30 mutants of the order verifier and the executor's
  order path, each red on its named tests, every file restored byte-for-byte.

Declaration. The native source's descriptor carries `knowledgeSource.erasure` = `{"protocol_version": 1, "kinds": ["note"]}`
(`Source.descriptor`, native.py) when it is built over the capability-mode store; the core files a note erase request
against a source only while its current descriptor declares this exact block. A source without that store, and the
Knowledge Fabric service, do not declare it. The kinds become `["note", "document"]` only when the API config sets
`documents.erasure` to `true` (default `false`). Turn it on only after a core that accepts the document kind is
deployed: the shipped core accepts `["note"]` only and refuses any other block as an invalid knowledge source, which
fails the whole descriptor publish and source registration, not only the erasure block.

## Document erasure kind (DD-7)

Core-signed erasure orders (`rh-knowledge-erasure-order+jwt`) also run against tombstoned original documents
(`doc/<32hex>`) on migrations `0022_documents` and later:

- Direct orders against a derived `.text` head (`doc/<32hex>.text`) are refused
  `erasure targets the original document, never its derived .text head`; erasing `doc/<32hex>` always erases its
  derived `.text` head, chunks, `lexical_chunks`, projections, and unreferenced CAS files in the same journalled run.
- Live documents (`tombstoned = false` on either `rb_publication.heads` or `rb_documents.documents`) are refused
  `erasure needs a tombstoned head: retire the live document first` before any journal step.
- Before the request is opened, in the transaction of the tombstone check, the executor reads the document's
  preserved commitments (`byte_length`, `released_sha256`, `derived_ref`, `derived_sha256`, `digestion_state`,
  `quarantine_sha256`, `quarantine_length`). After the erasure closed, `_verify_document_commitments` confirms
  `erased = true` and tombstoned, content-derived columns cleared, each preserved commitment equal to its value before
  the erasure, and `quarantine_sha256` / `quarantine_length` present for quarantined documents (`R-d`).
- That check runs after the erasure: its outcome is never a refusal. The envelope of a document order carries
  `document_verification` = `{"status": "verified" | "failed", "basis", "failures": [...]}`, and the CLI exits 4
  (not 2) when the status is `failed`, still printing and writing the envelope: the document is erased and the
  receipt stored. `basis` is `before-erasure`, `before-resume` (a resumed request whose `documents` step had
  already run) or `none` (a replay of a closed request: the absolute checks only). The failure codes are
  `document row missing`, `document row not marked erased`, `document metadata not cleared`,
  `byte_length commitment lost`, `quarantine commitments not preserved`, `baseline unavailable` and
  `<column> changed` for each preserved column. A note order's envelope has no `document_verification`.
- Before any step a document order can also be refused `unknown reference` (no head for the ref) and
  `unknown document reference` (a `doc/` head without its `rb_documents.documents` row).
- `requester_receipt_view` produces the non-disclosing requester summary (`"no copy remains reachable through this record"`,
  backup and optional WAL-archive deadlines, no `retained_shared` field); `admin_order_view` adds
  `bytes_status` (`"bytes retained: referenced elsewhere"` vs `"bytes removed"`) without naming other records or compartments.
