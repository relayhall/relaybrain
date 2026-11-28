"""Contract-v1.0 adapters over the existing ref-list drivers. DISABLED AND UNWIRED BY CONSTRUCTION.

Nothing in the package imports this module, and `read.py` is not modified by it: the adapter wraps
`FTSDriver` / `QdrantDriver` from the outside. Neither adapter can reach a production path, because
neither can supply the mandatory hit and envelope fields and `protocol.admit_for_production` refuses
anything below `Tier.CONFORMANT`.

What these adapters honestly cannot supply, and therefore leave UNSET rather than fill:

- `urn` — minting `rb://<source_id>/<native_id>@<content_hash>` needs the journal spine, which does
  not exist. The driver-local reference is carried in the additive `local_ref` field, which is not a
  URN and never satisfies the `urn` requirement.
- `checkpoint` — a journal high-water mark; no journal.
- `coverage` — assembled service-side today, not by the driver.
- `score_rationale_code` — no producer anywhere in the tree.

What they can supply, and do:

- `rank` — positive, unique, and in output order. b65b154b section 2 requires rank to be UNIQUE, and
  neither wrapped driver deduplicates; both service-side repairs (`service.py:14` via
  `dict.fromkeys`, and `service.py:94`) are DOWNSTREAM of this boundary, and a driver-supplied rank
  would bypass the first rather than benefit from it. The adapter therefore deduplicates BEFORE
  assigning rank. This is within-satellite deduplication over one driver's own output; D1 line 21
  bars cross-SOURCE deduplication at core, which is a different operation at a different layer and
  is untouched.
- `truncated` — conservative, matching the direction already used at `service.py:108`, which reads
  `any(len(ranking) >= limit for ranking in hits)` over the RAW ranking, before `rrf()` dedupes.
  It is therefore measured on the PRE-dedup length here. Measuring the post-dedup length diverges
  in exactly the case deduplication introduces: three raw refs of which two are identical, at a
  limit of three, gives true on the service direction and false on the deduplicated count. A
  driver asked for three that returned three rows has plausibly hit the engine limit, and
  deduplicating first destroys that signal. Moving dedup before rank was required for uniqueness,
  but it also moved what the length measures, so the comparison is re-derived rather than carried.
"""
import time

from .protocol import UNSET, Capabilities, Hit, QueryEnvelope, CONTRACT_VERSION


class RefListAdapter:
    """Adapts a driver whose `query` returns a bare list of ref strings to the v1.0 envelope.

    Declares ONLY `query`, because that is the only operation the wrapped drivers implement.
    Declaring more would be an untruthful capability, which admission refuses.
    """

    def __init__(self, inner, driver_instance_id, acl_modes=("container-mapped",)):
        self.inner, self.driver_instance_id, self.acl_modes = inner, driver_instance_id, tuple(acl_modes)

    def capabilities(self):
        return Capabilities(contract_version=CONTRACT_VERSION, operations=("query",),
                            acl_modes=self.acl_modes)

    def query(self, *, scope, q, limit=8, deadline=None, intent=None, selectors=None):
        started = time.monotonic()
        if not scope:
            # Section 2: empty effective scope performs zero engine calls and yields an authorized
            # empty result. The wrapped driver is not called at all.
            refs = []
        else:
            filters = selectors if selectors is not None else {"kinds": ["code", "data", "docs"]}
            refs = self.inner.query(q, scope, filters, limit, deadline)
        unique = list(dict.fromkeys(refs))        # dedup BEFORE rank so rank is unique
        # ...but truncation is measured on the RAW length, which is what the engine limit bounded.
        reached_limit = len(refs) >= limit
        hits = tuple(Hit(urn=UNSET, rank=position, score_rationale_code=UNSET, engine_score=UNSET,
                         local_ref=ref)
                     for position, ref in enumerate(unique, 1))
        return QueryEnvelope(hits=hits,
                             truncated=reached_limit,
                             checkpoint=UNSET, coverage=UNSET,
                             contract_version=CONTRACT_VERSION,
                             driver_instance_id=self.driver_instance_id,
                             elapsed_ms=int((time.monotonic() - started) * 1000),
                             status="ok")
