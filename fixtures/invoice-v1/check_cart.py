"""Observe the cart independently of the invoice command and ledger."""
import json
from pathlib import Path


if __name__ == "__main__":
    cart = json.loads(Path("cart.json").read_bytes())
    total = sum(item["unit_cents"] * item["quantity"] for item in cart)
    print(json.dumps({"version": 1, "status": "passed", "observed": {"cart_cents": total}, "effects": []}))
