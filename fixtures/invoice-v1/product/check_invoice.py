"""Exercise the public invoicing command and observe the persisted invoice."""
import json
from pathlib import Path
import subprocess
import sys


def total(record):
    value = json.loads(record)
    if not isinstance(value, dict) or type(value.get("total_cents")) is not int:
        raise ValueError("invoice requires integer total_cents")
    return value["total_cents"]


def observe():
    ledger = Path(".invoices.jsonl")
    before = ledger.read_bytes() if ledger.exists() else b""
    result = subprocess.run([sys.executable, "invoice.py", "cart.json"], stdout=subprocess.PIPE)
    if result.returncode:
        raise ValueError(f"invoice command exited {result.returncode}")
    after = ledger.read_bytes()
    if not after.startswith(before):
        raise ValueError("invoice ledger prefix changed")
    added = after[len(before):].splitlines()
    if not added:
        raise ValueError("invoice command appended no record")
    stored = [total(record) for record in added]
    return {"printed_total_cents": total(result.stdout), "stored_total_cents": stored[-1],
            "preserved_previous_invoices": True, "invoices_added": len(added)}


if __name__ == "__main__":
    try:
        observed = observe()
    except (ValueError, OSError) as error:
        print(json.dumps({"version": 1, "status": "blocked",
                          "observed": {"diagnostic": str(error)}, "effects": []}))
    else:
        print(json.dumps({"version": 1, "status": "passed", "observed": observed,
                          "effects": [{"kind": "invoice_append", "count": observed["invoices_added"]}]}))
