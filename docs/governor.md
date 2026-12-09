# Governor v0: note writes through RelayBrain (RB-11)

Status: build of the ratified RB-11 Governor v0 design (11 Oct 2026), declared change D-7. Module
`src/relaybrain/governor.py`; authority `Control.write_scope`; ledger `Control.write_event`; verifier
`security._verify_write_assertion`; routes in `http.py` (only when the deployment config has a
`governor` block). Deployment material: `deployment/governor/`. The wire contract, versioned beside the
core's write-door text, is `docs/governor-contract.md`. Amendment A1 (owner ruling E258(2), 14 Oct 2026):
non-project notes in the shared area, section "Non-project notes (Amendment A1)". Card 549cc51f (owner rulings
E298, E299, E310, 16 Oct 2026): the shared-area writer list arrives in the signed lifecycle snapshot, section
"Shared-area writer list in the lifecycle snapshot (549cc51f)".

## What it does

An agent asks the RelayHall core (the door) to propose a note. The core vouches for who is asking with a
WRITE assertion and relays the request here. RelayBrain:

1. verifies the write assertion and records its `jti` (a replayed write assertion is refused);
2. resolves the account and `W(account)`, the compartments it may write, from the lifecycle snapshot;
3. resolves the target (`default`, `personal`, or an opaque compartment id) and refuses every target
   outside `W(account)` with ONE code, `target_not_writable` (no existence oracle);
4. computes the note's audience as the INTERSECTION of its sources' audiences, on the RelayHall plane and
   on the Knowledge Fabric plane, and refuses a target audience broader than that;
5. asks the Knowledge Fabric broker, with RelayBrain's one relay-class credential, to render the note,
   checks the rendered stamps, and returns the exact bytes and the resolved audience (`preview_digest`);
6. at commit, re-resolves everything under the current snapshot, appends a write-ahead ledger event,
   commits through the broker, reads the note back through the RB-5 hydrate path and verifies its sha256.

RelayBrain stores proposal metadata only (hashes, ids, compartment ids, the audience digest, the broker
path). The rendered bytes live in process memory for the proposal's life: a restart turns open proposals
into `proposal_expired`, as the broker's own previews die with its process.

## Wire (behind the source channel, 1 MiB body cap)

`POST /knowledge/write/propose`, `/knowledge/write/preview`, `/knowledge/write/commit`. Request and
response bodies are JSON with `protocol_version: 1`; every refusal is
`{"protocol_version":1,"status":"refused","code":<code>}` (plus `ref` and `compartment {id,label}` for
`commit_unverified`, the same `compartment` the committed answer carries; no other code carries more).

| Verb | Request | 200 response |
|---|---|---|
| propose | `assertion` (op `propose`), `title` (1-200 chars), `content` (UTF-8, at most 262 144 bytes, no leading `---` block), `note_type` (`[a-z][a-z0-9-]{0,31}`, default `note`), `tags` (at most 16, `[a-z0-9-]{1,32}`), `target` (`{"kind":"default"}`, `{"kind":"personal"}`, `{"kind":"compartment","id":...}`, or the KF-CUT-T named aliases `{"kind":"shared"}` and `{"kind":"project","id":<RelayHall project UUID>}`; absent = default), `basis` (at most 25: `{"ref","compartment"}` of this source or `{"source","compartment"}` of another), `revision_of` (`{"ref","compartment"}`, optional), `expected_revision` (`"absent"`, or the 64-hex sha256 read, with `revision_of`), `retire` (optional boolean), `nonce` (optional client idempotency key), `links` (optional resolved note link handles) | `status:"proposed"`, `proposal_id`, `preview_digest`, `expires_at`, `content_base64`, `content_sha256`, `byte_length`, `target.compartment {id,label,kind}`, `audience`, `expected_revision`, `snapshot.generation` (plus optional `retire:true`, `links`) |
| preview | `assertion` (op `preview`), `proposal_id` | the same shape, re-resolved; a changed audience gives a new `preview_digest` |
| commit | `assertion` (op `commit`), `proposal_id`, `preview_digest`, `expected_revision` | `status:"committed"`, `ref`, `compartment {id,label}`, `sha256`, `committed_at` |

`preview_digest` = sha256 of the canonical JSON (sorted keys, `(",",":")` separators) of
`{proposal_id, content_sha256, target_compartment_id, expected_revision, relayhall_readers, knowledge_fabric_class}`,
where `relayhall_readers` is the sorted list of `user:<id>` / `group:<id>` grant subjects that read the
target and `knowledge_fabric_class` is `private:<actor>` or `base`. No generation and no `acl_version`.

### The write assertion

Header `alg` EdDSA, `typ` `rh-knowledge-write-assertion+jwt`, `kid` one of the source's pinned assertion
keys. Claims: every read claim (`iss`, `aud`, `act` = `relayhall-core`, `sub`, `grp`, `iat`,
`nbf` = `iat - 10`, `exp` with `0 < exp - iat <= 60`, `jti`) plus `op` (equal to the endpoint's verb) and
`tsk` + `prj` (both lowercase UUIDs, both present or both absent, never null; attested by the core). `jti`
is a non-empty string of at most 256 characters, kept in `write_jti` until `exp + 10 s`. The read
verifier refuses the write typ and this verifier refuses the read typ.

### Refusals (C.11)

| Code | HTTP | Where |
|---|---|---|
| `assertion_invalid` | 403 | verifier: typ, op, key, audience, lifetime, replayed `jti` |
| `unavailable` | 503 | inactive principal, stale binding or ACL, denied or expired snapshot; ledger append failed; broker unreachable; broker preview cap; global open ceiling |
| `target_not_writable` | 403 | any target outside `W(account)` (including `kf:shared` for an account not listed in `shared_notes`, and every other base compartment); an update whose target is not its stored compartment, or a shared note in a sub-folder of `knowledge/shared/`; an unmapped project at the broker |
| `no_private_scope` | 403 | the caller's OWN personal target without an identity-map entry (another account's personal compartment is `target_not_writable`, mapped or not) |
| `audience_exceeds_basis` | 403 | the INTERSECTION rule |
| `basis_unreadable` | 403 | a declared basis item the caller can no longer read, or in another compartment than declared |
| `not_own_note` | 403 | an update of a note not stamped `captured-by: relaybrain/<same account>` |
| `content_invalid` | 400 | shape, size, a frontmatter block in `content`, bad title / tags / type, a `kind` field (MM-2 reserved) |
| `content_secret_suspect` | 403 | the pre-scan over title and content (C.11 as amended by E140): a PEM header, a JWT shape, `X-KF-Credential` or `Bearer` followed by a token of 16+ characters (the bare words pass), the RelayHall credential shape `rh_<env>_<key id>.<secret>`, a bare 64-hex value its block does not mark as a digest (or one right after a credential label), or a bare token of 32+ characters whose entropy and case mixing are a random token's against its own alphabet (and, judged as it would be alone, each 40+ run inside it that is not mixed-case itself, above 4.5 bits as before E140 or random against its own alphabet, and the value it assigns with `=`) (docs/governor.md, "Secret pre-scan") |
| `audience_changed` | 409 | commit: the re-resolved digest differs from the stored one |
| `preview_mismatch` | 409 | commit: the caller's digest or expected revision differs from the proposal's |
| `revision_conflict` | 409 | broker CAS (preview or commit), or the stored note is gone |
| `proposal_expired` | 410 | unknown, foreign, expired or restarted proposal; broker preview gone |
| `egress_blocked` | 403 | broker private-marker scan |
| `daily_cap` | 429 | broker relay cap; RelayBrain per-account open-proposal ceiling (20 open, ledger reason `open_ceiling`) and daily commit quota (100 per account per UTC day) |
| `commit_unverified` | 502 | the read-back did not verify the write: the sha256 differs, the read failed, or the request deadline ran out before or during it (the write happened; `ref` and `compartment` returned; ledger `write-anomaly`) |
| `internal_error` | 500 | the broker rendered other stamps than C.10; an unexpected broker refusal |
| `reserved_name` | 403 | A1: a capture title the broker's slug rule turns into a file stem starting `moc-` or `hub-` (the curator's navigation names, which the read path never serves; refused before any broker call, so no broker preview is left behind, dd59ef60), or the broker rendered such a path anyway, in any compartment, or the broker refused one itself; nothing is written and no proposal is kept |

Broker relay codes map to these (the ledger keeps the broker code in `kf_code`): `cas_conflict` and
`not_found` -> `revision_conflict`; `project_unmapped`, `scope_denied` -> `target_not_writable`;
`not_own_note` -> `not_own_note`; `preview_cap`, `writes_disabled` -> `unavailable`; `preview_unknown`,
`preview_expired` -> `proposal_expired`; `egress_blocked`; `daily_cap`; `reserved_name` -> `reserved_name`;
anything else -> `internal_error` (or `unavailable` for a 5xx or 401).

## Secret pre-scan (C.11 as amended by E140)

Owner ruling E140 (12 Oct 2026, "tighten"): a pasted credential VALUE is refused before commit even without a
`Bearer` or `X-KF-Credential` prefix. The pre-scan runs over the title and the content before anything
leaves RelayBrain. Every rule answers the one closed code `content_secret_suspect` (403); the ledger
`decision` event carries the reason class `content_secret_suspect` and nothing of the value; no rule logs,
returns or raises with the value. `secret_rule` names the first rule that trips (for the calibration
script only; the ledger reason enum stays closed). The rules, first match wins:

| Rule (`secret_rule`) | Refuses |
|---|---|
| `pem`, `jwt` | a PEM block header; a JWT shape |
| `kf_credential`, `bearer` | `X-KF-Credential` or `Bearer` followed by a token of 16+ characters (the bare words pass) |
| `rh_credential` | the RelayHall credential shape `rh_<env>_<key id>.<secret>`, whatever its entropy (a dev or fixture key can be low-entropy and still a credential) |
| `bare_hex64` | a bare 64-hex value (the Knowledge Fabric credential shape, and a sha256 digest's), unless the block it stands in (its paragraph, list or table: text between blank lines) marks digests, or it is a sha256sum line (the value, two spaces or ` *`, a name). A credential label right before it refuses it even in such a block |
| `high_entropy` | a bare random token (below) |

A block marks digests with one of these WORDS: `sha`, `sha1`, `sha2`, `sha256`, `sha384`, `sha512` (also with
a hyphen, `sha-256`, and with `sum`/`sums` after it, `sha256sum`, `SHA256SUMS`), `digest(s)`, `hash`/`hashes`,
`checksum(s)`, `fingerprint(s)`, `manifest(s)`, `receipt(s)`, `seal(s)`, `pin`/`pins`/`pinned` or `sums`, in
any letter case. A word starts at a word start or at a camelCase hump (`packetSha`, `contentHash`,
`configDigest`) and ends at a word end or at a camelCase hump (`contentHashBytes`). A word that merely
contains one is not one and marks nothing: `spin`, `hashtag`, `indigestion`, a name ending in `-sha`,
`sealed`, and also `hashed`, `hashing`, `sealing` (r5; r4 matched the vocabulary as substrings, so any of
these let a bare 64-hex value through). A credential label is `credential`, `cred`, `token`, `secret`, `password`,
`passwd`, an `api`/`access`/`private`/`secret`/`session`/`signing` `key`, `bearer`, `authorization` or a
`KF_CRED...` name, with an optional `:` or `=`. Decision recorded here: a bare sha256 hex is treated as a
credential unless its block marks it as a digest, because the estate's own Knowledge Fabric credential has
exactly that shape and the two cannot be told apart by their characters.

The `high_entropy` rule. Candidates are the maximal runs of `[A-Za-z0-9_+/=.-]` of 32 or more characters.
UUIDs and hex runs of 32+ are cut out of a run first: they are identifiers and digests, judged by
`bare_hex64` (64-hex) or not at all (40-hex git object names, 32-hex ids). Each remaining piece of 32+ is a
secret when any of these tests says "random" (r5; r6 judges case per run and adds the last two):

- **against its own alphabet.** The piece's alphabet is the classes it uses, 26 per letter case and 10 for
  digits, plus each other symbol it carries (base62 is 62, base64url 64, lower-case base36 36; base32's
  A-Z and 2-7 count as 36). It is random when BOTH hold: its Shannon entropy per character, over its own
  character frequencies, is above `E_k(n) - 0.4` bits, where `E_k(n)` is the exact expected entropy of `n`
  characters drawn uniformly from `k` (`random_entropy`: 4.55 bits for 32 characters of base62, 4.27 for 32
  of base36, 4.71 for 64 of base36), or above 4.5 bits when that is lower (`entropy_bar`: an entropy the
  base called random stays random); AND its case mixing, the share of adjacent letter/digit pairs that
  switch between lower case, upper case and digits, is at least 0.56 of the share a uniform draw over its
  classes is expected to switch at (1 minus the sum of the squared class shares: 0.62 for base62, 0.40 for
  base36). A path, a CamelCase name or a slug switches far less often than a token of its classes while
  its entropy can be as high. A piece of one class (letters of one case alone, or digits alone) has no
  expected switching, and this test never refuses it.
- **the 50384da run rule, kept for runs that are not mixed-case**: a base64 or base64url run of 40+
  characters (`[A-Za-z0-9_-]` or `[A-Za-z0-9+/]`) above 4.5 bits per character. With it, no single-case
  token is refused less often than the base refused it. Mixed-case runs above 4.5 bits, the base's false
  positives (paths, CamelCase names), are left to the first test, where the case-mixing floor passes them.
  r6: the case is the RUN's own. r5 judged it over the whole piece, so a name, a key or a path joined to
  the token (`SESSION_SECRET=<token>`, `Secret=<token>`, `Docs/Keys/<token>.txt`) made the piece
  mixed-case and switched this rule off (the round-2 review of r5; figures below).
- **r6: each run that is not mixed-case, against its own alphabet**: the first test over the run alone. A
  run stops at `=` and `.`, and the first pattern also at `/`, so a single-case token after a key or inside
  a path or a URL is judged as it is alone; around it, the name or path dilutes the piece's case mixing
  under the floor, and the token itself can sit at or below 4.5 bits.
- **r6: the value of each `name=value`** (the text after an `=`, 32 characters or more), against its own
  alphabet: a mixed-case token assigned to a name is judged as it is alone (a mixed-case run is judged by
  no per-run test, and an upper-case name dilutes the piece's case mixing under the floor).

A piece right after a digest label (the WORD `sha256`, `sha-256`, `sha1`, `sha384`, `sha512`, `digest`,
`checksum` or `hash`, at a word start or a camelCase hump, with an optional `:`, `=` or `-`; r5: `rehash`
is not one) or carrying an SRI prefix (`sha384-...`) is a base64 digest and passes. Exempt by design and
why: UUIDs and other hex (identifiers; cut out); sha256 hex in a block that marks digests; base64 digests
after their label; base64 of short strings and every short id (below the 32-character floor); ordinary
URLs, paths and code identifiers (no syntax rule: their case mixing is low for their classes, or their
entropy is below a random token's of their alphabet); prose in any language (diacritics end a run).

How the numbers were chosen (`scripts/secret_prescan_calibration.py` reproduces every figure; `synthetic`
mode: 5000 seeded draws per shape, seed 20261012, 24 shapes, each pasted in seven contexts (r6): alone in a
sentence, after a lower-case, a capitalised and an upper-case key (`secret=`, `Secret=`, `SESSION_SECRET=`),
in a capitalised path (`Docs/Keys/<token>.txt`), in a lower-case path (`docs/keys/<token>.txt`) and in a URL
path (`https://forge.example.org/api/v1/<token>?x=1`), each with the count of draws the 50384da pre-scan
refuses ALONE and this one passes in the context; `scan` mode: counts only, per directory and rule, no note
name and no value). The floor, 32, is the lane brief's; at a floor of 16 (`--floor 16`) the scan refuses 2
of 16 shared canonical notes, 29 of 190 wrap-ups and 497 of 1392 RelayHall source notes, so it stays at 32.
The margin and the mixing ratio come from the grid margin 0.3/0.4/0.5 by ratio 0/0.45/0.50/0.56/0.60/0.65
(`--sweep`), with three constraints: (i) in every context, no shape refused less often than the 50384da
pre-scan refused it ALONE (`constraint_i below_50384da=none`), apart from the declared limit (a mixed-case
shape in a lower-case path or a URL path, printed apart as `declared_limit`; Limits, below). The bar is
50384da's recall alone because in a path its own recall is higher only through the path: the path's
characters, joined to the token in one run, lift the run above 4.5 bits, the mechanism of its false
positives on paths and CamelCase names (it refused 2 of the 16 canonical notes); its in-context recall is
printed beside the bar. The r4 rule, a 64-symbol bar with an absolute mixing floor of 0.35, failed (i) alone
on eight single-case shapes; r5 met it alone and failed it on 40 (shape, context) pairs at its own point (34
single-case pairs after a key or in a path, 6 mixed-case pairs after a key); the round-2 review's fix alone
(case judged per run) on the 6 mixed-case pairs. (ii) no shared canonical note refused; (iii) lower-case
base36 refused at least 95% of the time from 32 characters (the single-case shape the r4 review measured).
r6 meets (i) at margin 0.4 and 0.5 with ratios 0 to 0.60 and at margin 0.3 with ratios 0 and 0.45; (ii) at
ratios 0.56 and above; (iii) at margins 0.4 and 0.5 with ratios up to 0.56 and at margin 0.3 up to 0.45.
Among the points that meet all three, the one refusing the fewest notes, shared first and then sources:
margin 0.4, ratio 0.56 (6 of 364 shared, 150 of 1393 source notes), the r5 point. The only other point
that meets them, margin 0.5 with ratio 0.56, refuses the same shared notes and 252 source notes (r5: 236,
for 0.28 points more recall on 32-character mixed-case tokens; the pieces it added were almost all
lower-case letter-and-digit strings, 111 of 117, most of 40-47 characters and without separators, all
within 0.1 bit under the margin-0.4 bar). Ratio 0.60 misses (iii) (base36 at 32: 94.0% and 94.5%), ratios
0.50 and below miss (ii) (without the mixing floor, ratio 0, margin 0.4 refuses 11 of 16 canonical notes),
margin 0.3 misses (i) above ratio 0.45 and (ii) at it.

Measured on the non-private directories of the Knowledge Fabric vault mirror (12 Oct 2026; read-only, no
network, counts only; `knowledge/users/**` not scanned), notes refused by the 50384da pre-scan (the 40+
base64 run rule at 4.5 bits), by r4, by r5 and by r6. r6 was measured in one pass with 50384da and r5, when
the sources held one note more (1393); 50384da and r5 refuse the same notes there as in the r5 measurement:

| Directory | Notes | 50384da | r4 | r5 | r6 |
|---|---|---|---|---|---|
| `knowledge/shared/canonical` | 16 | 2 | 0 | 0 | 0 |
| `knowledge/shared/hubs` | 150 | 0 | 0 | 0 | 0 |
| `knowledge/shared/wrap-ups` | 190 | 3 | 4 | 6 (one by `bare_hex64`, five by `high_entropy`) | 6 (the same) |
| `knowledge/shared/**` (all) | 364 | 5 | 4 | 6 | 6 |
| `knowledge/sources/relayhall/**` | 1392 (r6: 1393) | 118 | 55 | 146 (60 by `bare_hex64`, 86 by `high_entropy`) | 150 (60 by `bare_hex64`, 90 by `high_entropy`) |
| `knowledge/projects/**` | 0 | 0 | 0 | 0 | 0 |

What trips, in words (no values read out): in shared, two hyphenated lower-case letter-and-digit strings
of 36-39 characters, a mixed-case path of 48-63 characters (letters, dots and slashes) just above the
mixing floor, a 48-63 character lower-case letter-and-digit string after a digest word that is not a label,
a 64+ character mixed-case base64 body (a key body's shape) and a 64+ character lower-case path; the 64-hex
one stands in a block that names no digest. In sources, 102 pieces: 56 lower-case letter-and-digit, 46 mixed-case; 44 path-like, 37
dotted or hyphenated, 21 without separators; 98 by the alphabet test, 4 by the kept base run rule.
Word-bounding the digest vocabulary (B2) moved the 64-hex refusals in sources from 40 to 60 notes (a strict
word match without the camelCase humps: 69); shared stays at 1. In the blocks of the 20 notes it newly
refuses, the vocabulary stood only inside other words (matches: `sha` with letters before 11, `pin` with
letters before 9, `receipt` inside a longer word 6, `hash` and `seal` with letters after 4 and 3,
`manifest` and `digest` with letters before 2 and 1). r6 adds four source notes and no shared one (one of
the four 50384da refused too): four lower-case letter-and-digit runs of 40-63 characters inside paths
(slashes, with hyphens or dots), found by the per-run alphabet test, and one hyphenated lower-case
letter-and-digit value of 32-39 characters after an `=`, found by the assigned-value test.

Synthetic recall ALONE, 50384da / r4 / r5 (5000 draws per shape; r6 refuses exactly the draws r5 refuses
alone: a token alone is its own piece and its own run). Draw by draw, r5 refuses every draw that 50384da or
r4 refuses on the single-case shapes; on the mixed-case shapes of 32-44 characters r4 refused 2-12 draws of
5000 that r5 passes, and 50384da 2-6 (case mixing under the floor). Alone, no shape is refused less often
than 50384da refused it. r5 claimed that "on any shape"; it held alone only: after a key or in a path r5
refused single-case tokens far less often (the round-2 review; the table after this one), which r6 repairs.

| Shape (characters) | 50384da | r4 | r5 |
|---|---|---|---|
| 64-hex | 0% | 100% | 100% |
| base62 32 / 36 / 40 / 64 | 0 / 0 / 97.64 / 100% | 99.76 / 99.82 / 99.92 / 100% | 99.52 / 99.70 / 99.84 / 100% |
| base64url 32 / 43 / 64 | 0 / 99.48 / 100% | 99.66 / 99.90 / 100% | 99.42 / 99.70 / 100% |
| base64 40 / 44 / 88 | 98.36 / 99.80 / 100% | 99.86 / 99.96 / 100% | 99.78 / 99.92 / 100% |
| lower-case base36 32 / 40 / 52 / 64 | 0 / 33.88 / 82.72 / 97.94% | 65.36 / 65.36 / 61.40 / 47.82% | 96.16 / 98.06 / 99.66 / 99.98% |
| upper-case base36 40 / 52 / 64 | 32.92 / 81.98 / 98.02% | 64.34 / 61.86 / 47.66% | 97.40 / 99.44 / 99.98% |
| base32 32 / 40 / 52 / 64 | 0 / 12.22 / 50.50 / 86.00% | 28.32 / 23.04 / 15.12 / 3.92% | 78.64 / 81.02 / 90.88 / 96.72% |
| lower-case letters 40 / 64 | 0.10 / 7.46% | 0 / 0% | 0.10 / 7.46% |

In context (the same draws; `synthetic` mode prints every shape in every context; r5 measured by the same
script against the r5 module). The round-2 review's fix alone (case judged per run, nothing else) left the
path and URL rows at 99.42% and 98.78% and the two mixed-case rows after `SESSION_SECRET=` at r5's figures
(measured with that fix patched in; lane receipt); the per-run alphabet test and the assigned-value test
close them. In brackets, r6's draws that 50384da refuses ALONE and r6 passes in the context.

| Shape (64 characters unless named) @ context | 50384da alone | 50384da in context | r5 | r6 |
|---|---|---|---|---|
| lower-case base36 @ `SESSION_SECRET=` | 97.94% | 97.94% | 48.22% | 99.98% (0) |
| upper-case base36 @ `secret=` | 98.02% | 98.02% | 66.90% | 99.98% (0) |
| lower-case base36 @ `Secret=` | 97.94% | 97.94% | 69.22% | 99.98% (0) |
| base32 @ `secret=` | 86.00% | 86.00% | 18.22% | 96.80% (0) |
| lower-case base36 @ `Docs/Keys/<token>.txt` | 97.94% | 100% | 73.76% | 99.98% (0) |
| upper-case base36 @ URL path | 98.02% | 100% | 35.90% | 99.98% (0) |
| base64url 43 @ `SESSION_SECRET=` | 99.48% | 99.48% | 98.52% | 99.92% (3, as alone) |
| base64 44 @ `SESSION_SECRET=` | 99.80% | 99.80% | 98.26% | 99.96% (2, as alone) |
| base64url 43 @ lower-case path (declared limit) | 99.48% | 99.70% | 99.36% | 99.36% (32) |
| base64url 43 @ URL path (declared limit) | 99.48% | 99.72% | 97.00% | 97.00% (149) |

Limits (declared): a hex credential of another length than 64 passes; a 64-hex credential in a block that
marks digests, without a credential label, passes, and a block marks digests with the WORD `pin` (also
`PIN`, as in a PIN code, and `Pin this`) and with a digest word at a camelCase hump (`pinCode`, `hashMap`,
as `packetSha` or `contentHash`): a bare 64-hex value in such a block passes (r5's word and hump rule; the
round-2 review measured all four); a token shorter than 32 characters passes unless a `Bearer`,
`X-KF-Credential` or `rh_` shape carries it; letters of one case alone are refused only by the kept base
run rule (40+ characters above 4.5 bits: 7.46% of 64-character lower-case draws, as 50384da), and digits
alone never (at most 3.3 bits per character, as 50384da); base32 is judged against the 36 symbols of its
classes, so 21% of 32-character and 3% of 64-character base32 draws pass; 0.3-0.6% of 32- to 36-character
and up to 0.3% of 40- to 44-character mixed-case base62/base64 draws pass alone (entropy under the bar or
case mixing under the floor), and 13 of the 120,000 calibration draws are refused by 50384da alone and
passed here (all mixed-case, 40-44 characters, case mixing under the floor; on every shape the recall alone
is still at least 50384da's). A MIXED-CASE token inside a lower-case path or a URL path is judged with the
path around it: case is judged per run, and a mixed-case run is left to the test over the whole piece,
where the path dilutes its case mixing (judging mixed-case runs alone as well refused a shared canonical
note, failing (ii)). In a lower-case path 97.6-100% of the mixed-case base62/base64 draws of 32-88
characters are refused, in a URL path 87.1-100% (32-36 characters: 87.1-91.5%, alone 99.4-99.7%); of the
40-64 character draws 50384da refuses alone, 2-52 per 5000 pass in a lower-case path and 4-247 in a URL
path (`declared_limit` in the calibration output). In a path 50384da also refused draws it passed alone
(the path lifted the run above 4.5 bits); r6 judges the token, so such a draw passes in the path as it
passes alone (1 of 5000 64-character base36 draws in `Docs/Keys/<token>.txt`). A false positive refuses
(the writer rewords or labels the digest); it never passes a secret.

## Authority, target and audience

`Control.write_scope(claims)` refuses exactly where the read `authority()` refuses. `W(account)` is the
set of active personal and project compartments the account (or a group bound to one of its `grp` claims)
holds a WRITE grant on, intersected with those it holds a READ grant on (the commit read-back runs under
the read scope), and a personal compartment only when it is the caller's own. Base compartments are never
in `W`, with one exception (A1): `kf:shared` for an account on the shared-area writer list, which is the
applied lifecycle snapshot's `shared_writers` element when the snapshot carries it and otherwise
`governor.shared_notes.accounts` (549cc51f, transition release).

Target: `default` = the task's project compartment in task context (`tsk`/`prj`), else the caller's
personal compartment. A named personal compartment that is not the caller's own answers `target_not_writable`
before any identity lookup, whether or not its owner has an identity-map entry (no existence oracle);
only the caller's own personal target answers `no_private_scope`. With `revision_of`, the target is the stored note's compartment (read under the
caller's current scope; another account's private note is refused before any broker read) and `target`
must be absent or equal to it.

Audience (INTERSECTION, checked at propose, preview and commit): with the implicit basis plus the declared basis,
`A_RH(target) ⊆ ⋂ A_RH(b)` and `A_KF(target) ⊆ ⋂ A_KF(b)`. The implicit basis (E854) is decided once at propose,
after the target and `W` checks, stored with the proposal (`basis_kind`) and re-checked, never re-inferred, at preview
and commit: `task` (task context: the task's project), `project_write` (no task context and a target project already
in `W`: that project; a capture, an update or a retire of the caller's own note), `shared` (no task context, `kf:shared`,
A1) or `personal` (no task context otherwise: the caller's personal compartment). `default` without a Task is still the
personal compartment: a project is never chosen for the caller. A `project_write` proposal whose project leaves `W` is
`target_not_writable` at the next verb, never re-based on the personal area. The answer names the kind
(`audience.basis.kind`); the note carries `relayhall_project` and no `relayhall-task-id`, and the relay sends no
`X-KF-Task-Id`. Details: docs/governor-contract.md, "Implicit basis (E854)".

- `A_RH` is over grant subjects: personal -> `{owner}`; project -> its read-grant subjects; base -> every
  admitted principal. The caller is also covered by a group grant bound to one of its own `grp` claims;
  every other comparison is strict.
- `A_KF`: personal -> `private` (both household actors' private-DM credentials); project or base ->
  `base` (every content credential, including the LiteLLM MCP). `private` is a strict subset of `base`.
- A declared item of another source is unresolved: `A_RH = {caller}`, `A_KF = private`.

## Non-project notes (Amendment A1, owner ruling E258(2))

Side notes and MOC-type notes that belong to no project are written into the shared knowledge area, the
base compartment `kf:shared`, as the household owner-DM class could before the Governor. Design:
`RB-11-AMENDMENT-A1-NONPROJECT-WRITES` (owner records).

- **Who.** `kf:shared` joins `W(account)` only for an account on the shared-area writer list (the applied
  snapshot's `shared_writers` element when it carries one, else `governor.shared_notes.accounts`; section
  "Shared-area writer list in the lifecycle snapshot (549cc51f)"), and only while that compartment is active
  and in the caller's read scope. RelayBrain sees the account, never the connector, so every connector of a
  listed account qualifies. With neither source nobody writes the shared area (fail closed). The account's
  own personal compartment is writable as before.
- **How it is named.** By its opaque compartment id (`{"kind":"compartment","id":<kf:shared id>}`) or, since
  KF-CUT-T, by the named alias `{"kind":"shared"}`, which resolves to the same row and is decided by the same
  checks; `default` and `personal` are unchanged, so the shared area is only ever an explicit choice.
- **Where.** Directly in `knowledge/shared/` (`knowledge/shared/<stem>.md`), never in `hubs/`, `wrap-ups/`,
  `canonical/` or another sub-folder: the stamps defence refuses a rendered path elsewhere, and an update of
  a note in a sub-folder is `target_not_writable`.
- **Curator files untouched.** A file stem starting `moc-` or `hub-` is the curator's navigation name: the
  driver never reads one (so an update of one is `target_not_writable` before any broker read), and a
  capture whose rendered path has one is `reserved_name` (in every compartment; before A1 such a note was
  written and then reported `commit_unverified`). dd59ef60: the Governor applies the broker's slug rule
  (`capture_stem`, written out in `governor.py`) to a capture title first and refuses a reserved stem before
  asking the broker for a preview, so a reserved title leaves no broker preview on the one relay credential's
  preview cap, which the open-proposal ceilings would not count. The rendered-path check after the preview
  stays as the defence for a broker whose slug rule differs (that case can still leave a preview until it
  expires). Every other note is protected by the own-note rule
  (`captured-by: relaybrain/<same account>`).
- **Audience.** `A_RH(kf:shared)` is every admitted principal and `A_KF` is `base`. Without task context the
  implicit basis of a `kf:shared` target is `kf:shared` itself (naming it is the explicit act); in task
  context the implicit basis is the task's project, so a shared target is `audience_exceeds_basis`. A
  declared private, project or other-source basis item also refuses it; a declared shared note does not.
  The preview lists every active account's label as readers, `owner_only: false`, class `base`.
- **Stamps (E189 fill rule).** `visibility: shared`, `captured-by: relaybrain/<account>`, `owner: <account>`;
  no `group` (the signed rule derives it from `relayhall_project`, which a shared note does not have), no
  `relayhall_project`, no task id. MOC-type notes are ordinary shared notes with `note_type` `moc`.
- **Relay wire.** `target_scope: "shared"` and the header `X-KF-Relay-Area: shared` (instead of
  `X-KF-Relay-Actor` / `X-KF-Relay-Project`); the broker must accept them (a Knowledge Fabric change outside
  this repository). The core must accept `target.compartment.kind` `base` in a proposal answer (a core
  change outside this repository).
- **Ceilings.** Unchanged; shared proposals and commits count against the same per-account ceilings.

## Shared-area writer list in the lifecycle snapshot (549cc51f)

Owner rulings E298 (design ratified with its recommended answers), E299 (the independent check's F1 repair, with
F2 and F3) and E310 (no bespoke approval kind in this card). The RelayHall core governs the writer list of the
organisation-wide shared area (an administrator panel and a CLI verb, each change with step-up and audited; MCP
reads it only) and delivers it inside the signed lifecycle snapshot it already exports. RelayBrain only reads it.

- **Element.** The optional top-level `shared_writers`: a list of `{"scope": "organisation", "accounts":
  [<account id>, ...]}`. Exact rules: `docs/governor-contract.md` section 9.
- **Validation, fail closed (F3).** `lifecycle.verify_shared_writers`, called by `verify_snapshot`: a list; each
  item an object with exactly `scope` and `accounts`; each scope at most once; each id a string, unique in its
  list, present in the same snapshot's `accounts` array and active there. Any violation fails the WHOLE snapshot
  like every other malformed shape: the lifecycle is denied, so every read (`refused`) and every write
  (`unavailable`, ledger reason `snapshot_refused`) is refused, and `/healthz` reports `lifecycle_refresh_failed`,
  until a well-formed snapshot is applied. It never falls back to the config list. A scope other than
  `organisation` raises `shared_writers_scope_unsupported` (`SHARED_WRITER_SCOPES`, which card ca241314 widens for
  per-group spaces); every other violation raises `shared_writers_malformed`. These name the verifier's
  exception only: the snapshot-deny ledger event still carries no reason.
- **Storage (F4).** Tables `shared_writers(scope, account)` and `snapshot_elements(name, generation)`, reset on
  every newly applied generation like `managed_grants` and written in the same transaction. A replay of the same
  generation changes nothing (the early return). `Control.write_scope` honours the rows only while the marker
  names the applied generation, so rows that another generation left behind (an older build that applied later
  generations without resetting them) never decide.
- **Precedence (transition release).** Element present: it decides (an empty list = nobody) and
  `governor.shared_notes.accounts` is ignored. Element absent: the config list decides exactly as before (no
  block = nobody). Element malformed: the whole snapshot is denied, never a fallback. The Governor logs one line
  per applied generation (logger `relaybrain.governor`, level WARNING so it reaches the service log without
  logging configuration) naming the source that decided, `snapshot` or `config`, with the generation and the
  number of accounts, never an account id.
- **Where it is applied.** `Control.write_scope` returns the applied list as its sixth item, read in the same
  connection as `W`; `Governor._authority` applies the precedence and adds `kf:shared` (the driver's base id).
  Base compartments stay outside lifecycle management: the list is never modelled as grants on `kf:shared`.
- **Latency (F2).** The core exports every 15 s, RelayBrain refreshes every 5 s, and propose, preview and commit
  each re-resolve authority: a removed writer loses the shared area at its next verb after the snapshot that
  drops it is applied, about 15 s plus 5 s after the change. An open proposal is then refused
  `target_not_writable` at preview or commit, before any broker call.
- **Upgrade window.** The new tables start empty, so until the first newly applied generation after an upgrade
  (at most one export interval) the config list decides, which is the decision the source made before it.
- **Preview wording.** The E260(2) statement and writers line name the list that decided. They are not in
  `preview_digest`, so a list change rewords an open preview without changing its digest.
- **Core side (outside this repository).** The exporter emits only ids present in its exported, active, human
  accounts (F3), so an account outside the export selection never denies the snapshot. Transition: once the core
  emits the element (even an empty list), the config list stops deciding; the first administrator act after
  that core ships lists the current writers, or the core omits the element until its list has rows.
- **Later release.** A later release removes `governor.shared_notes` and its preflight refuses the key. In this
  release the key stays allowed as the fallback and `deployment/governor/preflight_governor.py` is unchanged
  (its "absent ... fail closed" line describes the config fallback only).
- **PostgreSQL line.** The PostgreSQL lifecycle consumer (prepared, not active) checks an exact top-level key
  set and refuses a snapshot carrying the element: `docs/lifecycle-capabilities.md`.

## Credentials (N6)

RelayBrain holds TWO Knowledge Fabric credentials: the RB-5 read credential (`kf.credential_file`,
unchanged) and the Governor's relay-class write credential (`governor.credential_file`). They must be
different files and different values; both are read per call with a shape check, sent only to the
configured broker over an opener with no proxy and no redirects, and never logged, returned or placed in
an exception. The caller never supplies or sees either.

## Configuration (`governor` block; deployment config, never Git)

```json
"governor": {
  "credential_file": "/run/relaybrain-kf-governor/credential",
  "proposal_ttl_seconds": 540,
  "kf_timeout_seconds": 4.0,
  "request_deadline_seconds": 7.0,
  "open_per_account": 20,
  "open_total": 40,
  "daily_commits_per_account": 100,
  "shared_notes": {"accounts": ["<RelayHall account principal id>"]}
}
```

`shared_notes` (A1) is optional: absent, nobody writes the shared area; present, `accounts` is a list of 1 to 64
distinct lowercase canonical UUIDs (RelayHall account principal ids) and nothing else, or the source refuses to
start. Since 549cc51f it is the FALLBACK only: it decides while the applied lifecycle snapshot carries no
`shared_writers` element and is ignored while it does. NOTE: a later release removes the key, and its preflight
refuses it.

The broker URL and the identity map are the `kf` block's (one broker for the write and the read-back),
so the governor requires exactly one `kf` driver. `proposal_ttl_seconds` is at most 540 (below the
broker's 600 s preview life); `open_total` is at most 49 (below the broker's per-credential preview cap
of 50, which every account shares behind the one relay credential). `request_deadline_seconds` (default 7)
bounds the whole request, the broker commit and the read-back included: the core dials with 8 s and the
gateway cuts at 9 s, so a commit answers inside the core's dial. The read-back runs to
`min(deadline, now + kf_timeout_seconds)`, never past the deadline; one that cannot finish inside it is
`commit_unverified`, never a late `committed`. A deployment config that sets the key explicitly keeps its
own value.

## Ledger (C.15)

Every decision appends a `write` event (schema 2 since E854; schema 1 had no `basis`) to the hash chain:
`decision_id`, `op`, `phase` (`decision`, `write-intent`, `write-commit`, `write-anomaly`), `decision`, `reason`,
`kf_code`, `jti`, `sub`, `account`, `proposal_id`, `target_compartment`, `audience_digest`, `content_sha256`,
`kf_path_sha256`, `task`, `project`, `basis` (the proposal's implicit basis kind; null before a verb decided it),
`generation`, `acl_version`. Closed enums; fail closed. Schema-1 rows stay in the chain unchanged (the chain hashes each
stored body as it is), on the kf target's SQLite chain and on the native target's `rb_governor.ledger` (proposed
migration 0024 admits schema 2 there). Join keys:
the core's `assertion_jti` = `jti`; `decision_id` = the broker audit's `relay_decision`; the account id is
in the core row, the event, the broker entry and the note stamp. The read access audit and its enums are
unchanged.

## Controls and the tests that hold them

| Control | Code | Tests (tests/test_governor.py unless named) |
|---|---|---|
| write typ | `security._verify_write_assertion` | `G5ForgeryAndReplay.test_a_read_typed_token_carrying_every_write_claim_is_refused`; tests/test_write_assertion.py `test_typ_is_the_write_typ_only` |
| op | same | `test_a_write_assertion_for_another_verb_is_refused`; `test_op_must_equal_the_endpoint_verb` |
| jti replay set | `Governor._verify` | `test_a_replayed_jti_is_refused` |
| W(account) | `Governor._propose` (`target.cid not in W`) | `G2CompartmentRule.test_one_code_for_...` |
| one code for another account's personal compartment (no existence oracle) | `Governor._as_target` (owner before the identity lookup) | `G2CompartmentRule.test_another_accounts_personal_compartment_is_target_not_writable_whether_or_not_its_owner_is_mapped` (`test_the_callers_own_unmapped_personal_compartment_keeps_no_private_scope` holds the other side) |
| KF-plane half of INTERSECTION | `Governor._check_rule` (`ok_kf`) | `test_basis_private_note_plus_project_target_exceeds_on_the_knowledge_fabric_plane`, `test_no_task_project_target_row_4_and_4b`, `test_unresolved_basis_row_6` |
| E854 project-write basis only for a project target in W, without task context (mutants P1, P4) | `Governor._basis_kind`, `Governor._audience` | tests/test_governor_project_write.py `T7T8UnchangedBases.test_t7_default_without_a_task_stays_personal`, `test_t8_with_a_task_the_task_project_stays_the_basis` |
| E854 W before the audience check (P2) | `Governor._propose` | `T3T4T6Refusals.test_t3_one_code_for_every_project_the_caller_cannot_write`, `test_t6_a_project_outside_w_is_target_not_writable_before_any_audience_check` |
| E854 the stored basis is re-checked, never re-inferred (P3) | `Governor._reresolve` (`basis_kind`), `Governor._audience` | `T1T2ProjectWriteWithoutTask.test_t1_a_named_project_in_w_without_a_task_is_proposed_previewed_committed_and_read_back`, `T9OwnProjectNoteUpdates.test_t9_an_update_of_ones_own_project_note_without_a_task_is_a_project_write`, `T5AuthorityAfterPropose` |
| RelayHall-plane half | `Governor._check_rule` (`ok_rh`) | `test_relayhall_plane_broader_project_is_refused` |
| own note (RelayBrain) | `Governor._propose` | `test_update_of_a_note_not_stamped_by_the_same_account_is_not_own_note` |
| frontmatter refusal | `_opens_with_frontmatter` | `test_content_with_a_frontmatter_block_is_content_invalid` |
| secret pre-scan shapes (PEM, JWT, the two credential strings) | `secret_rule` (`pem`, `jwt`, `kf_credential`, `bearer`) | `ContentAndLimits.test_the_secret_pre_scan_refuses_key_shaped_values_before_the_broker` |
| E140 64-hex rule | `_bare_hex_credential` (`if not marked`) | `SecretPreScanE140.test_a_bare_64_hex_value_is_refused` |
| E140 digest marking by block, sha256sum line | `_bare_hex_credential` (`_DIGEST_WORD`, `_SUM_LINE`) | `test_a_64_hex_value_its_block_marks_as_a_digest_passes` |
| r5 a digest word may start and end at a camelCase hump | `_WORD_START`, `_WORD_END` (the hump alternatives) | `test_a_64_hex_value_its_block_marks_as_a_digest_passes` (the compound cases) |
| r5 the digest vocabulary is words, not substrings (B2) | `_DIGEST_WORD` (`_WORD_START`, `_WORD_END`) | `test_a_bare_64_hex_value_is_refused` (the `contains ...` cases) |
| E140 credential label before a 64-hex | `_bare_hex_credential` (`_CREDENTIAL_LABEL`) | `test_a_credential_label_refuses_a_64_hex_value_even_in_a_digest_block` |
| E140 entropy rule (and its margin) | `_high_entropy_token`, `_random_token`, `entropy_bar`, `ENTROPY_MARGIN` | `test_bare_high_entropy_tokens_are_refused` |
| r5 the entropy bar is never above the base's 4.5 bits | `entropy_bar` (`min(bar, BASE_RUN_BITS)`) | `test_bare_high_entropy_tokens_are_refused` (the 88-character case) |
| r5 a single-case piece is judged against its own alphabet (B1) | `_alphabet`, `entropy_bar`, `_alphabet_random` (`MIXING_RATIO * switching`) | `test_a_64_character_single_case_random_token_is_refused` |
| r5 the base run rule is kept for single-case runs (B1) | `_single_case_base_run` | `test_the_base_run_rule_still_refuses_single_case_runs` |
| r6 the kept base run rule judges case per run (a name joined by `=` never excuses a token) | `_single_case_base_run` (`_mixed_case(run)`, not the piece's) | `test_a_single_case_token_after_an_env_name_is_refused` |
| r6 a single-case run inside a path is judged against its own alphabet | `_single_case_random_run` | `test_a_single_case_token_in_a_path_is_judged_as_it_is_alone` |
| r6 the value of a `name=value` is judged against its own alphabet | `_assigned_value_random` | `test_a_mixed_case_token_assigned_to_a_name_is_judged_as_it_is_alone` |
| E140 entropy comparison (mixing alone never refuses) | `_alphabet_random` | `test_case_mixing_without_random_entropy_passes` |
| E140 candidate floor 32 | `CANDIDATE_FLOOR` | `test_short_base64_of_known_strings_passes` |
| E140 case-mixing floor; the base run rule never judges a mixed-case run (r5 piece, r6 run) | `MIXING_RATIO`, `_mixing`; `_single_case_base_run` (`not _mixed_case(run)`) | `test_mixed_case_names_pass_on_their_case_mixing` |
| r6 a mixed-case run inside a path is left to the test over the whole piece | `_single_case_random_run` (`not _mixed_case(run)`) | none: constraint (ii) of the calibration holds it (judging mixed-case runs alone refuses a shared canonical note); the declared limit above |
| E140 rh_ credential shape | `_RH_CREDENTIAL` | `test_an_rh_credential_shape_is_refused` |
| E140 UUID and long-hex cut | `_IDENTIFIER` | `test_uuids_and_long_hex_inside_a_token_run_are_cut_out` |
| E140 base64 digest after its label, SRI | `_DIGEST_LABEL`, `_SRI` | `test_a_base64_digest_right_after_its_label_passes` |
| r5 the base64 digest label is a word | `_DIGEST_LABEL` (`_WORD_START`) | `test_bare_high_entropy_tokens_are_refused` (the `rehash` case) |
| the refusal carries the code alone (answer, ledger, logs) | `Governor._validate_propose`, `secret_suspect` | `test_the_refusal_names_no_value_in_the_answer_the_ledger_or_the_logs` (ordinary content: `test_ordinary_content_passes`) |
| stamps defence | `Governor._check_render` | `test_stamps_defence_refuses_a_broker_that_renders_other_stamps` |
| write-ahead ledger | `Governor._commit` (`write-intent` before the broker) | `CommitControls.test_a_failed_intent_append_means_no_kf_call`, `test_the_write_ahead_event_precedes_the_kf_commit` |
| read-back sha | `Governor._read_back` | `test_a_read_back_that_differs_is_commit_unverified_with_the_ref` |
| `commit_unverified` carries the target compartment (the core seals `ref` + `compartment`) | `commit_compartment`, one builder for both commit answers | `CommitControls.test_commit_unverified_carries_the_compartment_the_committed_answer_carries`, `test_the_committed_and_unverified_answers_share_one_compartment_builder` |
| read-back inside the request deadline | `Governor._read_back` (`min(deadline, ...)`, then the late-answer check) | `test_a_read_back_past_the_request_deadline_is_never_dialled`, `test_a_read_back_that_answers_after_the_request_deadline_is_commit_unverified`; `WireAndConfig.test_the_default_request_deadline_answers_inside_the_cores_8_s_dial` |
| audience pinned by content (F11) | `Governor.digest` | `G6Snapshot.test_a_project_read_grant_changed_between_preview_and_commit_is_audience_changed`, `test_unchanged_grants_across_many_generations_still_commit` |
| A1 `kf:shared` in W only for a listed account | `Governor._authority` | tests/test_governor_nonproject.py `E258Refusals.test_an_account_not_listed_is_target_not_writable`, `E258FailClosedConfig.test_without_the_block_no_account_writes_the_shared_area` |
| A1 implicit basis of a shared target | `Governor._basis_kind` / `Governor._audience` (`shared`, `target.kind == "base"`) | `E258SharedNotes.test_s1_a_side_note_round_trips_with_the_e189_stamps`; the boundary: `E258Refusals.test_task_context_cannot_write_the_shared_area_s2`, `test_a_declared_private_project_or_other_source_basis_is_refused_s3` |
| A1 reserved navigation names | `Governor._propose` (`excluded(capture_stem(title))` before the broker, `excluded(path)` after) | `E258Refusals.test_a_rendered_reserved_name_is_refused_for_every_target_kind`, `E258Refusals.test_a_reserved_title_leaves_no_broker_preview` |
| A1 shared root on update | `Governor._stored_note` (`in_shared_root`) | `E258Refusals.test_a_note_in_a_shared_sub_folder_is_never_updated` |
| A1 shared stamps and root on capture | `Governor._check_render` | `E258Refusals.test_stamps_defence_for_a_shared_note` |
| A1 config shape, fail closed | `shared_accounts`; preflight `check_config` | `E258FailClosedConfig.test_an_invalid_block_refuses_start_up`, `E258Preflight` |
| 549cc51f element shape; a malformed element denies the snapshot, reads included (F3) | `lifecycle.verify_shared_writers` (from `verify_snapshot`); `Lifecycle.apply` (reject) | tests/test_shared_writers_snapshot.py `Malformed.test_each_malformed_element_denies_the_snapshot_reads_included`, `test_an_unsupported_scope_carries_its_own_code`, `test_a_malformed_element_fails_the_refresh_readiness`, `test_a_valid_or_absent_element_verifies` |
| 549cc51f the element decides and the config list is ignored | `Governor._shared_writers` | `Precedence.test_the_element_decides_and_config_is_ignored`, `test_an_empty_list_means_nobody_writes`, `test_a_malformed_element_never_falls_back_to_config` |
| 549cc51f the config list decides only without the element; absent is never "everyone" | `Governor._shared_writers`, `Governor._authority` | `Precedence.test_without_the_element_config_decides_exactly_as_today`, `NeitherSource.test_neither_element_nor_config_means_nobody_writes` |
| 549cc51f the snapshot list decides `kf:shared` in W | `Control.write_scope` (`_shared_writer_list`), `Governor._authority` | `SnapshotDecides.test_a_listed_account_writes_the_shared_area`, `test_an_unlisted_account_is_target_not_writable` |
| 549cc51f rows reset per generation and bound to it (F4) | `Lifecycle.apply` (reset, marker), `Control._shared_writer_list` (marker generation) | `Generations.test_a_new_generation_resets_the_previous_rows`, `test_the_same_generation_replay_keeps_the_rows`, `test_rows_another_generation_left_are_never_honoured` |
| 549cc51f removal at the next verb (F2) | `Governor._reresolve` | `Removal.test_removal_takes_effect_at_the_next_verb` |
| 549cc51f a stale snapshot refuses as before | `Control.write_scope` (unchanged) | `Stale.test_a_stale_snapshot_refuses_as_today` |
| 549cc51f the writers line names the list that decided, outside the digest | `Governor._audience` (`writers`) | `WritersLine.test_the_writers_line_names_the_list_that_decided`, `test_a_list_change_rewords_an_open_preview_but_keeps_its_digest` |
| 549cc51f one source line per generation, no account id | `Governor._shared_writers` | `SourceLog.test_one_line_per_generation_names_the_source` |

## Native target (default store N4, design 8.1 [C6])

`governor.target` is a deployment setting: `kf` (the default: everything above, through the broker) or `native`, the
store's own PostgreSQL (`governor_native.py`). The homelab keeps `kf`.

Unchanged on the native target: the wire and its codes, the write assertion and its replay set, the relay-side
authority (`Control.write_scope`, the snapshot's `shared_writers` with its 549cc51f precedence: owner ruling E438(4)
lets the native target ship only while the Governor reads the writer list from this relay's own lifecycle store, and
the store's lifecycle record keeps its 13 keys), the target rule, the INTERSECTION rule, the secret pre-scan, the
reserved-name check, the ceilings (20 open per account, 40 open in total, 100 commits per account per UTC day, 32 KiB
per proposal) and the TTL (540 s).

What the broker did is done here, one row per broker-side code (`governor_native.PARITY`, pinned by
`tests/test_governor_native.py`): the frontmatter stamps (rendered as RB-11 C.10 lays them out, checked by the same
`_stamps_ok`), the own-note rule (the note row's owner, as well as the stamp), the expected-revision compare-and-set
(at propose, and on the head's version and hash inside the commit), the private-marker egress scan (at commit, for
every note that is not personal: `native.private_markers`, case-insensitive), the daily relay cap (per store
deployment and UTC day: `native.daily_commits_total`, default 400). Codes with no native mechanism (relay headers,
relay reads, vault paths) are `n/a` rows.

The commit (C.8): the write-intent event is appended first, in its own transaction; then ONE transaction as
`relaybrain_governor` locks the proposal row, takes the day's cap lock (one advisory lock per store deployment and UTC
day, held to the commit) and counts both daily caps under it (the relay cap and the account's 100), re-checks that the
store compartment is still the one the proposal resolved (else `target_not_writable`), writes the CAS bytes and
commitment, the head (create-only, or the compare-and-set), the revision, the note row and an outbox row
`notes/index`, and closes the proposal. `relaybrain-ingest` consumes that outbox row (`ingest.NoteIndexWorker`, as
`relaybrain_ingest`): it adopts the row into a job, keyword-indexes every live note head whose current revision has no
`rb_lexical.lexical_chunks` row (CAS bytes, sha256 verified, the pipeline's parser and chunker), and completes the job,
so a committed note is found by keyword search within one ingest poll. The write-commit event is appended after the read-back verified the note, as
on the kf target; one difference stays declared: the proposal's status is `committed` inside the write transaction
(so a duplicate commit finds it), and a failed read-back moves it to `unverified`. A concurrent commit of the same proposal waits on the row lock and answers the stored result after
its own read-back (100 commits of one proposal write once). The read-back uses the READ login
(`relaybrain_governor_reader`, which executes only `rb_governor.note_head`) and the CAS bytes: the head carries the proposal's sha256, is
live (no tombstone, no erasure request), a note of its type in the target's store compartment owned by the account,
and the target is readable under the caller's current relay-side scope; otherwise the proposal becomes `unverified`
and the answer is `commit_unverified` (502) with the ref: the write happened. A repeated commit of a committed proposal
reads back again before it answers.

Erasure: the Governor writes only as `relaybrain_governor`, so the store's guards stand on every write: 0018's
`erased_head_guard` (23514, it fires before 0017's door), 0017's door (55000) and an open erasure (55006) all answer
`target_not_writable` and write nothing. An update is refused at propose already when an erasure request was ever
opened for the reference. Retire (slice D-2, below) writes a tombstoned version; nothing deletes.

State: `write_proposals`, `write_jti` and the ledger are in schema `rb_governor` (migration `0019_governor`, registered
at its approved bytes under owner ruling E601; its provisioning is `deployment/target-roles/provision-governor.sql`;
the review record stays in `docs/proposals/0019-governor/README.md`). Proposal rows hold metadata only. The kf target
stays the default: `governor.target` defaults to `kf`, and a deployment that does not set `native` never connects to
`rb_governor`.

Configuration (`governor` block): `{"target": "native", "native": {"write_conninfo_file": "/abs/write",
"read_conninfo_file": "/abs/read", "deployment_id": "<store deployment uuid>", "cas_root": "/abs/cas",
"private_markers": [...], "daily_commits_total": 400, "connect_timeout_seconds": 3}}` plus the ceilings above. No
`credential_file` (no broker). The two files are distinct, neither is the kf driver's read credential, and each
connection's session user must be its login (`relaybrain_governor`, `relaybrain_governor_reader`).

Documents on the native target keep the split's posture (stand-alone design v0.2 G1, slice S2), so moving
`governor.target` from `kf` to `native` changes no document admission. `governor.documents.accounts` (no `store` key
under `native`) is read with the split's rule: a list of distinct Account ids admits documents from those Accounts
only and to their personal targets only; `"*"` admits every Account and starts only with document erasure on; any
other value refuses start-up. Absent, every Account may write documents, as before. In every case, a binary document
(any admitted type that is not text: PDF, office files, images, audio, video, archives) goes to a personal target only,
at propose and again at commit (`target_not_writable`): the private-marker scan reads a non-personal original as text
at commit, and a binary original has no text before digestion. The rule is keyed on the document store being native
(split or native target), not on the split; widening it waits for a post-commit scan of derived text.

Slice D-2 (notes design v1.2 sections 3 and 4; E499 (2)) adds, on the same wire: the 256 KiB note body and the 1 MiB
write request; the `via` claim and the `authority` stamp; the retire flag; governed links with `rb:link/<32 hex>`
tokens and their refusal codes; the preview digest over the link list; the client nonce. A proposal row records the
true rendered byte length (migration `0021_proposal_byte_length` widened 0019's bound, owner rulings E813 / E816).

Deploy order (no answer a core cannot read, in either order): a write assertion WITHOUT `via` comes from a core that
predates D-2. Its propose is read exactly as before D-2: `retire`, `links` and `nonce` are `content_invalid`, and
governed-link syntax in the body is not parsed, so it stays text and no D-2 refusal code is answered. A D-2 core signs
`via` (and sends a large body or the D-2 fields) only to a source whose registered descriptor declares
`knowledgeSource.write.door_revision: 2`, which the operator publishes after this release and its gateway's 1 MiB
write locations are live.

## Deferred by design (not built here)

Promotion to `shared/canonical` (and any shared sub-folder) and a review-hold queue (A1 writes only the
shared root); a named target kind `shared` (A1 names the compartment by id); shared writes from task context; tombstones and redaction; attachments (`kind`
is reserved and refused); token scopes per container; derived summaries and MOC proposals; board-source
basis resolution (treated as unresolved); a project directory outside the KF base scopes; the MOC curator
key alias; read-side replay detection; a request to become a shared-area writer (E310: it comes with the
universal change requests, card e97e65ea); per-group shared spaces (card ca241314). RelayBrain is the only write path for RelayHall sessions; it is
not the only writer of the vault.
