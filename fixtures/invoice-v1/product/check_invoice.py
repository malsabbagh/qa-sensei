"""Exercise the public invoicing command and observe the persisted invoice."""
import json
from pathlib import Path
import subprocess
import sys


ledger = Path(".invoices.jsonl")
before = ledger.read_bytes() if ledger.exists() else b""
run = subprocess.run([sys.executable, "invoice.py", "cart.json"],
                     capture_output=True, text=True, check=True)
after = ledger.read_bytes()
added = after.removeprefix(before).splitlines()
observed = {
    "printed_total_cents": json.loads(run.stdout)["total_cents"],
    "stored_total_cents": json.loads(added[-1])["total_cents"],
    "preserved_previous_invoices": after.startswith(before),
    "invoices_added": len(added),
}
print(json.dumps({"version": 1, "status": "passed", "observed": observed,
                  "effects": [{"kind": "invoice_append", "count": len(added)}]}))
