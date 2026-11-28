"""The search budget: whose clock bounds one search (card 3e0ae06e).

A caller names the time it will wait for this source in the search request's optional `budget_ms`
(RelayHall core sends its per-source dial budget less its own return margin). When it does, that budget
IS the search's deadline: every store query and every hydration read is bounded by it, so a cold store
answer that fits the caller's budget is released instead of being cut by a shorter local constant.

When the caller names no budget, RelayBrain's own `DEFAULT_SEARCH_SECONDS` governs, exactly as before.

A search that runs out of time reports retrieval `partial` with reason `deadline` (never an empty
success) and names the budget that governed it in `deadline_fired`:
  caller_deadline  the budget the caller named in `budget_ms`
  source_deadline  RelayBrain's own default budget (the caller named none)
"""

DEFAULT_SEARCH_SECONDS = 3.0
CALLER_BUDGET_MAX_MS = 8000  # selector-v2 `sourceSearchRequest.budget_ms`, and core's own timeoutMs ceiling


def search_deadline(now, budget_ms=None):
    """The monotonic deadline of one search started at `now`."""
    if budget_ms is None:
        return now + DEFAULT_SEARCH_SECONDS
    if isinstance(budget_ms, bool) or not isinstance(budget_ms, int) or not 1 <= budget_ms <= CALLER_BUDGET_MAX_MS:
        raise ValueError("invalid budget_ms")
    return now + budget_ms / 1000.0


def deadline_fired(budget_ms):
    """Which budget a `deadline` reason belongs to."""
    return "source_deadline" if budget_ms is None else "caller_deadline"
