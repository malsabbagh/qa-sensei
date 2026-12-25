"""Corrected expense ledger: multiplies unit_cents * quantity, persists append-only, rejects negatives."""
import json
from pathlib import Path
import sys


def main():
    items = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    for item in items:
        if item["unit_cents"] < 0 or item["quantity"] < 0:
            print(json.dumps({"total_cents": None, "rejected": True}))
            return
    total_cents = sum(item["unit_cents"] * item["quantity"] for item in items)
    record = json.dumps({"total_cents": total_cents, "rejected": False})
    with Path(".ledger.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(record + "\n")
    print(record)


if __name__ == "__main__":
    main()
