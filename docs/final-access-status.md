# Inactive PostgreSQL final access candidate

Implements the independently reviewed fence v3 at f117f0991f64c193357dad6ef5fb3601b35e51e9d9aafda2fab6370ab2edd751. Private foundation branch only. Migrations 1/2 unchanged.

The canonical codec binds exact immutable response bytes, current publication fields and PostgreSQL authority observations. The finalizer takes deployment shared lock, bounded sorted publication locks and chain-head exclusive lock last; current lifecycle writers take deployment exclusive lock. A changed candidate refuses the whole request conservatively. Its successful transaction exit is required before constructing a single-use envelope. Retries return custody only, and any transaction ambiguity suppresses content. The post-ack confirmation and clock guard may only suppress; logical release is distinct from physical send.

## Explicit incomplete activation gates

This is an inactive trusted-owner synthetic library, not an activated native response path. Attempt/Prepared/clock constructors are trusted internal adapters, not cryptographic capabilities. Prepared bytes must come from reviewed CAS hydration and existing source response validation; this module does not implement hydration or duplicate selector schema normalization. Its request fingerprint seam requires that normalization already passed. No raw requests can call these functions.

Existing Guardian.verify couples invalid assertion refusal to legacy SQLite audit. This candidate does not introduce another verifier or edit Guardian. Same-assertion revalidation callbacks are fixture-only trusted seams pending coordinated single-Guardian integration and exactly-one audit ownership across all service paths. No callback is accepted from an untrusted caller.

Schema 3 has no SECURITY DEFINER privilege API or role grants. Explicit segment registration and synthetic publication are trusted owner fixture helpers. Direct DML, chain-head owner changes, parent-lock bypass, runtime identities and privileged mutation procedures remain unqualified. Owner fixtures do not prove runtime-role safety. Migration SQL has not been executed; source/SQL independent review and separate static harness review precede any disposable database run.

The codec and logical guard have pure regression checks. These are not proof of PostgreSQL races, actual commit acknowledgement delay, CAS-to-response correctness, transport framing, deployment clock bounds or runtime permission revocation. Actual SQL harness must prove those database cases before integration. No activated MCP mutable-dictionary or native HTTP byte writer exists here. Clock operating bounds remain explicit assumptions until deployment qualification.

Historical SQLite audit remains a separate immutable segment. No ingestion, real notes/vectors, historical audit rewriting, S2 journal implementation, role provisioning, DEV/TST pin or deployment was changed.

Graphify AST coverage excludes SQL; transaction behavior requires direct SQL/source and actual database review.
