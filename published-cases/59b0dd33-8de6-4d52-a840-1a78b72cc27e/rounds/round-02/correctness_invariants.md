## Stage 2 Analysis: Code Correctness & Invariants

**Changed hunk under scrutiny:** `shipping.py:3` — `if subtotal_cents > 5000:` (previously `>= 5000`).

### Boundary/invariant trace

1. **Boundary case `subtotal_cents == 5000` (exactly $50.00):**
   - The docstring contract at `shipping.py:2` states free shipping on orders of **$50 or more**.
   - Path: `shipping_fee(5000)` → `5000 > 5000` is `False` → falls through to `return 599` at `shipping.py:5`.
   - Result: an exactly-$50 order is charged $5.99, violating the documented contract. This is a strict off-by-one introduced by the changed line.
   - **Prior finding F1 remains valid** — the head SHA is unchanged since the prior round, the fix was never applied, so the defect must be re-raised (not resolved).

2. **Other boundaries:** `0` → 599 (reasonable), negative inputs → 599 (no caller or validation contract exists in-repo; the impact map shows only the definition at `shipping.py:1`, no downstream callers), so no correctness defect provable at 1 hop.

3. **No other interactions:** the file has no exception paths, resources, closures, or mutable defaults; the sole observable behavior change is the `5000` boundary.

### Verdict

One confirmed defect: the `>=` → `>` change breaks the documented free-shipping threshold at exactly $50.00. Fix: restore `if subtotal_cents >= 5000:`.

CANDIDATE_CLAIMS_JSON
```json
[{"path":"shipping.py","side":"RIGHT","line_start":3,"line_end":3,"severity":"should_fix","category":"correctness","title":"Off-by-one: orders of exactly $50 (5000 cents) are charged $5.99 shipping, contradicting the 'free on $50 or more' docstring"}]
```
