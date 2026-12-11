### Recommendation: Changes Requested

The diff changes the free-shipping threshold in `shipping.py:3` from `subtotal_cents >= 5000` to `subtotal_cents > 5000`. The docstring contract ('Shipping is free on orders of $50 or more') is violated at exactly $50.00: an order of 5000 cents now falls through to `return 599` and is charged shipping. This is a concrete, customer-facing pricing regression introduced by the changed line, confirmed against the repository source. Fix: restore `>=`.

## Blockers
None.

## Should Fix
- **[new inline] `shipping.py:3` (RIGHT)** Off-by-one: orders of exactly $50 (5000 cents) are charged $5.99 shipping, contradicting the 'free on $50 or more' docstring — A customer ordering exactly $50.00 is charged a $5.99 shipping fee, violating the documented free-shipping contract. This is a customer-facing pricing regression introduced by this PR.

## Subtract / Simplify
None.

## Nits
None.

## Resolved Since Prior Round
- `shipping.py:3` Off-by-one: orders of exactly $50 (5000 cents) are charged $5.99 shipping, contradicting the 'free on $50 or more' docstring

## Dropped on verification
None.

ANVIL_REVIEW_SUMMARY: recommendation=Changes Requested blockers=0 should_fix=1 subtract=0 nits=0 dropped=0
