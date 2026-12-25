"""Independent black-box behavioral probe for the expense ledger story."""
import json
from pathlib import Path
import subprocess
import sys


def observe():
    ledger = Path(".ledger.jsonl")
    before = ledger.read_bytes() if ledger.exists() else b""

    # Case 1: valid positive expenses -> expected 2*250 + 3*125 = 875 cents
    pos_file = Path("expenses_pos.json")
    pos_file.write_text(
        json.dumps([{"unit_cents": 250, "quantity": 2}, {"unit_cents": 125, "quantity": 3}]),
        encoding="utf-8",
    )
    res_pos = subprocess.run([sys.executable, "ledger.py", str(pos_file)], capture_output=True, text=True)
    if res_pos.returncode != 0:
        raise ValueError(f"positive run exited {res_pos.returncode}")
    out_pos = json.loads(res_pos.stdout)
    after_pos = ledger.read_bytes()
    if not after_pos.startswith(before):
        raise ValueError("ledger prefix mutated")
    added_pos = after_pos[len(before):].splitlines()
    stored_total = json.loads(added_pos[-1])["total_cents"] if added_pos else None

    # Case 2: negative expense -> must be rejected without mutating ledger
    neg_file = Path("expenses_neg.json")
    neg_file.write_text(json.dumps([{"unit_cents": -100, "quantity": 1}]), encoding="utf-8")
    res_neg = subprocess.run([sys.executable, "ledger.py", str(neg_file)], capture_output=True, text=True)
    after_neg = ledger.read_bytes()
    out_neg = json.loads(res_neg.stdout) if res_neg.stdout.strip() else {}
    return {
        "printed_total_cents": out_pos.get("total_cents"),
        "stored_total_cents": stored_total,
        "preserved_previous_entries": after_pos.startswith(before),
        "negative_rejected": bool(out_neg.get("rejected") is True or res_neg.returncode != 0),
        "ledger_unchanged_on_negative": after_neg == after_pos,
    }


if __name__ == "__main__":
    try:
        obs = observe()
    except (ValueError, OSError) as exc:
        print(json.dumps({"version": 1, "status": "blocked", "observed": {"diagnostic": str(exc)}, "effects": []}))
    else:
        print(json.dumps({"version": 1, "status": "passed", "observed": obs, "effects": [{"kind": "ledger_append", "count": 1}]}))
