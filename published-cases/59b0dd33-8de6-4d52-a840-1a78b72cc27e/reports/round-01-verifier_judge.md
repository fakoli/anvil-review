### Recommendation: Changes Requested

## Verification Summary

Verified against the pre-staged snapshot of `shipping.py` (head): the diff changes the free-shipping threshold from `subtotal_cents >= 5000` to `subtotal_cents > 5000`, while the docstring on line 2 states the contract: *"Shipping is free on orders of $50 or more."*

**Confirmed defect (`shipping.py:3`):** an order of exactly $50.00 (5000 cents) no longer qualifies for free shipping — the condition `5000 > 5000` is false, so the function returns `599` instead of `0`. This silently breaks the documented contract and charges a customer $5.99 on a $50.00 order. No in-repo callers exist beyond the definition (Stage 0 caller scan), so nothing else contradicts the docstring; the docstring remains the authoritative contract. The fix is to restore `>=` (or, if the intent genuinely changed to "over $50", update the docstring — but "or more" clearly implies `>=`).

Severity calibrated to `should_fix`: a concrete, reproducible logic regression introduced by this diff, but confined to a single boundary value with no in-repo callers demonstrating downstream breakage.

## Blockers
None.

## Should Fix
- **[new inline] `shipping.py:3` (RIGHT)** Off-by-one: orders of exactly $50 (5000 cents) are charged $5.99 shipping, contradicting the 'free on $50 or more' docstring — A customer ordering exactly $50.00 is charged a $5.99 shipping fee despite the documented free-shipping contract for orders of $50 or more. This is a customer-facing pricing regression introduced by this PR, and code now disagrees with its own documented contract.

## Subtract / Simplify
None.

## Nits
None.

## Dropped on verification
None.

ANVIL_REVIEW_SUMMARY: recommendation=Changes Requested blockers=0 should_fix=1 subtract=0 nits=0 dropped=0
