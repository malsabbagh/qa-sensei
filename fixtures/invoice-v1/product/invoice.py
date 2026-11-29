"""Append an invoice for the supplied cart and print its total in cents."""
import json
from pathlib import Path
import sys


cart = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
invoice = {"total_cents": sum(line["unit_cents"] for line in cart)}
record = json.dumps(invoice)
with Path(".invoices.jsonl").open("a", encoding="utf-8") as ledger:
    ledger.write(record + "\n")
print(record)
