#!/usr/bin/env python3
"""Create a disposable Git candidate and its version 1 spec for the synthetic cart requirement.

Run it with the Python that has qa-sensei installed: version 1 plans require the checker to use
that interpreter. Writes <out>/product (a new Git repository) and <out>/spec.json. Nothing is
checked or executed. Each execution of the example checker appends one line to <out>/dispatch.log.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

CASES = {
    "fix": "the reviewed fix; the check should pass",
    "bug": "the pre-fix baseline, a negative control; the check must fail",
    "silent": "the fix with a checker that prints no observation; evidence is incomplete",
    "slow": "the fix with a checker that exceeds its 2 second timeout; evidence is incomplete",
}

BUGGY = '''def total_cents(items):
    return sum(item["unit_cents"] for item in items)
'''
FIXED = '''def total_cents(items):
    return sum(item["unit_cents"] * item["quantity"] for item in items)
'''
ITEMS = [{"name": "pen", "unit_cents": 125, "quantity": 3}, {"name": "pad", "unit_cents": 350, "quantity": 1}]
EXPECTED = {"total_cents": 725}  # 3 x 125 + 1 x 350, derived from REQ-CART-1, not from the product


def checker(case):
    lines = [
        "import json",
        "from pathlib import Path",
        "import sys",
        "import time",
        "",
        "here = Path(__file__).resolve().parent",
        'with (here.parent / "dispatch.log").open("a", encoding="utf-8") as log:',
        '    log.write("check_total\\n")',
        "sys.path.insert(0, str(here))",
        "from cart import total_cents",
        "",
        'items = json.loads((here / "cart.json").read_text(encoding="utf-8"))',
    ]
    if case == "slow":
        lines.append("time.sleep(10)")
    if case == "silent":
        lines.append("total_cents(items)  # computed but never reported")
    else:
        lines += [
            'print(json.dumps({"version": 1, "status": "passed",',
            '                  "observed": {"total_cents": total_cents(items)},',
            '                  "effects": [{"kind": "dispatch_log_append", "count": 1}]}))',
        ]
    return "\n".join(lines) + "\n"


def git(repo, *args):
    env = {k: os.environ[k] for k in ("HOME", "PATH") if k in os.environ}
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "LC_ALL": "C",
        "GIT_AUTHOR_NAME": "QA Example", "GIT_AUTHOR_EMAIL": "qa@example.invalid",
        "GIT_COMMITTER_NAME": "QA Example", "GIT_COMMITTER_EMAIL": "qa@example.invalid",
        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    })
    result = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-C", str(repo), *args],
                            env=env, capture_output=True, text=True, timeout=30, check=True)
    return result.stdout.strip()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                     epilog="; ".join(f"{k}: {v}" for k, v in CASES.items()))
    parser.add_argument("--case", choices=sorted(CASES), default="fix")
    parser.add_argument("--out", required=True, help="new directory (refused if it exists)")
    args = parser.parse_args(argv)
    try:
        import qasensei  # noqa: F401
    except ImportError:
        print(f"refused: {sys.executable} has no qa-sensei installed", file=sys.stderr)
        return 2
    out = Path(args.out).resolve()
    product = out / "product"
    try:
        product.mkdir(parents=True)
    except FileExistsError:
        print(f"refused: {product} already exists; choose a new directory", file=sys.stderr)
        return 2
    (product / "cart.py").write_text(BUGGY, encoding="utf-8")
    (product / "cart.json").write_text(json.dumps(ITEMS) + "\n", encoding="utf-8")
    (product / "check_total.py").write_text(checker(args.case), encoding="utf-8")
    git(product, "init", "--object-format=sha1", "-q")
    git(product, "add", "cart.py", "cart.json", "check_total.py")
    git(product, "commit", "-qm", "Cart baseline")
    base = git(product, "rev-parse", "HEAD")
    if args.case != "bug":
        (product / "cart.py").write_text(FIXED, encoding="utf-8")
        git(product, "commit", "-qam", "Multiply each unit price by its quantity")
    head = git(product, "rev-parse", "HEAD")
    spec = {
        "version": 1,
        "workflow_id": "cart-total",
        "repository": str(product),
        "candidate_commit": head,
        "checks": [{
            "id": "REQ-CART-1",
            "required": True,
            "argv": [sys.executable, str(product / "check_total.py")],
            "expected": EXPECTED,
            "fixtures": ["check_total.py", "cart.json"],
            "timeout_seconds": 2 if args.case == "slow" else 10,
        }],
    }
    (out / "spec.json").write_text(json.dumps(spec, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"case": args.case, "spec": str(out / "spec.json"), "base_commit": base,
                      "candidate_commit": head}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
