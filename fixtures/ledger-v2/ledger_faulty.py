"""Faulty baseline expense ledger: exits 0 while ignoring quantity and allowing negatives."""
import json
from pathlib import Path
import sys


def main():
    items = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    # BUG: ignores quantity and does not reject negative entries.
    total_cents = sum(item["unit_cents"] for item in items)
    record = json.dumps({"total_cents": total_cents, "rejected": False})
    with Path(".ledger.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(record + "\n")
    print(record)


if __name__ == "__main__":
    main()
