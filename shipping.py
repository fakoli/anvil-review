def shipping_fee(subtotal_cents: int) -> int:
    """Shipping is free on orders of $50 or more."""
    if subtotal_cents >= 5000:
        return 0
    return 599
