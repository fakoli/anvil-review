**Analysis:**

The only change is `shipping.py:3` switching `subtotal_cents >= 5000` to `subtotal_cents > 5000`. The function's documented contract (docstring, line 2) states free shipping applies on orders of **$50 or more**, i.e., `subtotal_cents >= 5000` should qualify for free shipping. With the new strict `>` comparison, an order of exactly $50.00 (5000 cents) is charged $5.99 — a direct contract violation and a customer-facing pricing regression introduced by this PR.

- No other hunks, no callers beyond the module itself (per the impact map), no hygiene/secret issues, no scope creep. The single defect is the off-by-one boundary regression, which matches the prior round's open finding (head SHA unchanged, so it remains unfixed).

**Verdict:** Re-raise the prior finding — still present, `should_fix`.

CANDIDATE_CLAIMS_JSON
```json
[{"path":"shipping.py","side":"RIGHT","line_start":3,"line_end":3,"severity":"should_fix","category":"correctness","title":"Off-by-one: exactly $50 orders charged shipping, contradicting 'free on $50 or more' contract"}]
```
