## Stage 2 Analysis — Contracts, Hygiene & Simplicity

**Finding: contract/documentation mismatch — off-by-one on free-shipping threshold (`shipping.py:3`)**

- The function's docstring (`shipping.py:2`) states the public contract: *"Shipping is free on orders of $50 or more."* $50 = 5000 cents, so "or more" means `subtotal_cents >= 5000`.
- The diff changes `if subtotal_cents >= 5000:` to `if subtotal_cents > 5000:`, so an order of exactly $50.00 (5000 cents) is now charged the $5.99 fee. This silently breaks the documented contract and is almost certainly a regression (e.g., a customer ordering exactly $50 gets charged).
- The 1-hop caller map shows `shipping_fee` has no in-repo callers beyond the definition itself, so nothing else contradicts the docstring; the docstring remains the only statement of the contract, and the new code violates it. Either restore `>=` or, if `>` was truly intended, update the docstring — but given the phrasing "or more", `>=` is the correct fix.

**Hygiene / simplicity:** No secrets, paths, or out-of-scope additions; the change is minimal in size. No other issues.

CANDIDATE_CLAIMS_JSON
```json
[{"path":"shipping.py","side":"RIGHT","line_start":3,"line_end":3,"severity":"should_fix","category":"correctness","title":"Off-by-one: free-shipping threshold now excludes orders of exactly $50 (5000 cents), contradicting docstring 'or more'"}]
```
